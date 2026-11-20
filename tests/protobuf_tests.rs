//! Protobuf projection: an independent wire reader checks the shipped encoder.
//!
//! The reader below is written from the published schema in
//! `active_infinity::protobuf`, not from the encoder, so the two sides are
//! independent implementations of the same contract. It also enforces the
//! properties a consumer relies on: exact length prefixes, no bytes left over
//! after a message, and forward-compatible skipping of unknown fields.

#[cfg(feature = "json")]
use active_infinity::interop::to_redacted_json;
use active_infinity::interop::{canonical_redacted, intents, resolve_path, SECRET_MARKER};
#[cfg(feature = "json")]
use active_infinity::ir::InterpPart;
use active_infinity::ir::{hash_hex, AnnotationKind, ProvEntry, ProvValue, Provenance};
use active_infinity::{
    encode, hash_image, to_protobuf, InfinityModule, Inode, NodeId, SecretBytes, UnitTag,
};
use prost::Message;

// ---------------------------------------------------------------------------
// reader
// ---------------------------------------------------------------------------

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn varint(&mut self) -> u64 {
        let mut value = 0u64;
        let mut width = 0usize;
        for shift in (0..64).step_by(7) {
            let byte = *self.buf.get(self.pos).expect("truncated varint");
            self.pos += 1;
            width += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                assert!(
                    width == 1 || byte != 0,
                    "non-minimal varint (trailing zero group)"
                );
                return value;
            }
        }
        panic!("varint longer than 64 bits");
    }

    fn key(&mut self) -> (u32, u8) {
        let key = self.varint();
        ((key >> 3) as u32, (key & 7) as u8)
    }

    fn bytes(&mut self) -> &'a [u8] {
        let len = self.varint() as usize;
        let end = self.pos.checked_add(len).expect("length overflow");
        assert!(end <= self.buf.len(), "length prefix runs past the buffer");
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        slice
    }

    fn string(&mut self) -> String {
        String::from_utf8(self.bytes().to_vec()).expect("utf-8 field")
    }

    fn double(&mut self) -> f64 {
        let bytes: [u8; 8] = self.bytes_fixed_8();
        f64::from_bits(u64::from_le_bytes(bytes))
    }

    fn bytes_fixed_8(&mut self) -> [u8; 8] {
        let end = self.pos + 8;
        assert!(end <= self.buf.len(), "fixed64 runs past the buffer");
        let mut out = [0u8; 8];
        out.copy_from_slice(&self.buf[self.pos..end]);
        self.pos = end;
        out
    }

    fn skip(&mut self, wire: u8) {
        match wire {
            0 => {
                self.varint();
            }
            1 => {
                self.bytes_fixed_8();
            }
            2 => {
                self.bytes();
            }
            5 => {
                let end = self.pos + 4;
                assert!(end <= self.buf.len(), "fixed32 runs past the buffer");
                self.pos = end;
            }
            other => panic!("unexpected wire type {other}"),
        }
    }
}

fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

/// Encoders must emit fields in ascending field-number order (repeated fields
/// repeat the same number); a decoder that relies on it needs the guarantee
/// checked.
fn ascending(previous: &mut u32, field: u32) {
    assert!(
        field >= *previous,
        "fields must ascend: {field} after {previous}"
    );
    *previous = field;
}

// ---------------------------------------------------------------------------
// projected model
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
enum PValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    DurationMs(u64),
    Quantity(Box<PValue>, String),
    List(Vec<PValue>),
    Record(Vec<(String, PValue)>),
    Blob {
        hash: Vec<u8>,
        size: u64,
        media_type: String,
        tainted: bool,
    },
    Env {
        name: String,
        default: Option<Box<PValue>>,
    },
    Expr(String),
}

#[derive(Debug, PartialEq)]
struct PBinding {
    name: String,
    value: PValue,
}

#[derive(Debug, PartialEq)]
struct PAnnotation {
    subject: u32,
    kind: String,
    text: String,
    flag: bool,
    // INF-PROTOBUF-01: the subject's dotted path (field 5), present exactly
    // when the subject is resolvable from the root or a binding; and the
    // constraint expr's path (field 3 of the Constraint message).
    subject_path: Option<String>,
    expr_path: Option<String>,
}

#[derive(Debug, PartialEq)]
struct PModule {
    content_hash: Vec<u8>,
    total_size: u64,
    // INF-PROTOBUF-03: the projection format version (field 8), present
    // exactly when the encoder wrote it; `decode_module` refuses a
    // projection whose version is missing or is not 2.
    format_version: Option<u32>,
    root: Option<PValue>,
    bindings: Vec<PBinding>,
    producer: Option<String>,
    // INF-PROTOBUF-02: the provenance model (field 3) and tool (field 4),
    // present exactly when the module carries them.
    model: Option<String>,
    tool: Option<String>,
    provenance_entries: Vec<(String, PValue)>,
    annotations: Vec<PAnnotation>,
    extensions: Vec<(u64, Vec<u8>)>,
}

fn decode_value(bytes: &[u8]) -> PValue {
    let mut cursor = Cursor::new(bytes);
    let (field, wire) = cursor.key();
    let value = match field {
        1 => {
            assert_eq!(wire, 2);
            assert!(cursor.bytes().is_empty(), "Null carries no body");
            PValue::Null
        }
        2 => {
            assert_eq!(wire, 0);
            PValue::Bool(cursor.varint() != 0)
        }
        3 => {
            assert_eq!(wire, 0);
            PValue::Int(zigzag_decode(cursor.varint()))
        }
        4 => {
            assert_eq!(wire, 1);
            PValue::Float(cursor.double())
        }
        5 => {
            assert_eq!(wire, 2);
            PValue::Text(cursor.string())
        }
        6 => {
            assert_eq!(wire, 2);
            let mut inner = Cursor::new(cursor.bytes());
            let (inner_field, inner_wire) = inner.key();
            assert_eq!((inner_field, inner_wire), (1, 0));
            let ms = inner.varint();
            assert!(inner.done());
            PValue::DurationMs(ms)
        }
        7 => {
            assert_eq!(wire, 2);
            let mut inner = Cursor::new(cursor.bytes());
            let (value_field, value_wire) = inner.key();
            assert_eq!((value_field, value_wire), (1, 2));
            let value = decode_value(inner.bytes());
            let (unit_field, unit_wire) = inner.key();
            assert_eq!((unit_field, unit_wire), (2, 2));
            let unit = inner.string();
            assert!(inner.done());
            PValue::Quantity(Box::new(value), unit)
        }
        8 => {
            assert_eq!(wire, 2);
            let mut inner = Cursor::new(cursor.bytes());
            let mut items = Vec::new();
            while !inner.done() {
                let (item_field, item_wire) = inner.key();
                assert_eq!((item_field, item_wire), (1, 2));
                items.push(decode_value(inner.bytes()));
            }
            PValue::List(items)
        }
        9 => {
            assert_eq!(wire, 2);
            let mut inner = Cursor::new(cursor.bytes());
            let mut fields = Vec::new();
            while !inner.done() {
                let (field_field, field_wire) = inner.key();
                assert_eq!((field_field, field_wire), (1, 2));
                let mut entry = Cursor::new(inner.bytes());
                let (name_field, name_wire) = entry.key();
                assert_eq!((name_field, name_wire), (1, 2));
                let name = entry.string();
                let (value_field, value_wire) = entry.key();
                assert_eq!((value_field, value_wire), (2, 2));
                let value = decode_value(entry.bytes());
                assert!(entry.done());
                fields.push((name, value));
            }
            PValue::Record(fields)
        }
        10 => {
            assert_eq!(wire, 2);
            let mut inner = Cursor::new(cursor.bytes());
            let (hash_field, hash_wire) = inner.key();
            assert_eq!((hash_field, hash_wire), (1, 2));
            let hash = inner.bytes().to_vec();
            let (size_field, size_wire) = inner.key();
            assert_eq!((size_field, size_wire), (2, 0));
            let size = inner.varint();
            let (media_field, media_wire) = inner.key();
            assert_eq!((media_field, media_wire), (3, 2));
            let media_type = inner.string();
            let (tainted_field, tainted_wire) = inner.key();
            assert_eq!((tainted_field, tainted_wire), (4, 0));
            let tainted = inner.varint() != 0;
            assert!(inner.done());
            PValue::Blob {
                hash,
                size,
                media_type,
                tainted,
            }
        }
        11 => {
            assert_eq!(wire, 2);
            let mut inner = Cursor::new(cursor.bytes());
            let (name_field, name_wire) = inner.key();
            assert_eq!((name_field, name_wire), (1, 2));
            let name = inner.string();
            // Additive field 2 (INF-INTEROP-06): the projected default,
            // as a nested Value. Absent when the Env has no default.
            let mut default = None;
            if !inner.done() {
                let (default_field, default_wire) = inner.key();
                assert_eq!((default_field, default_wire), (2, 2));
                default = Some(Box::new(decode_value(inner.bytes())));
            }
            assert!(inner.done());
            PValue::Env { name, default }
        }
        12 => {
            assert_eq!(wire, 2);
            let mut inner = Cursor::new(cursor.bytes());
            let (kind_field, kind_wire) = inner.key();
            assert_eq!((kind_field, kind_wire), (1, 2));
            let kind = inner.string();
            assert!(inner.done());
            PValue::Expr(kind)
        }
        other => panic!("unknown Value field {other}"),
    };
    assert!(cursor.done(), "trailing bytes inside a Value");
    value
}

fn decode_annotation(bytes: &[u8]) -> PAnnotation {
    let mut cursor = Cursor::new(bytes);
    let (subject_field, subject_wire) = cursor.key();
    assert_eq!((subject_field, subject_wire), (1, 0));
    let subject = cursor.varint() as u32;
    let mut annotation = PAnnotation {
        subject,
        kind: String::new(),
        text: String::new(),
        flag: false,
        subject_path: None,
        expr_path: None,
    };
    let mut previous = 1u32;
    while !cursor.done() {
        let (field, wire) = cursor.key();
        ascending(&mut previous, field);
        match field {
            2 => {
                assert_eq!(wire, 2);
                annotation.kind = "intent".into();
                annotation.text = cursor.string();
            }
            3 => {
                assert_eq!(wire, 2);
                annotation.kind = "constraint".into();
                let mut inner = Cursor::new(cursor.bytes());
                let (source_field, source_wire) = inner.key();
                assert_eq!((source_field, source_wire), (1, 2));
                annotation.text = inner.string();
                let (expr_field, expr_wire) = inner.key();
                assert_eq!((expr_field, expr_wire), (2, 0));
                let expr = inner.varint();
                // Additive field 3 (INF-PROTOBUF-01): the expr's dotted path.
                let mut expr_previous = 2u32;
                while !inner.done() {
                    let (field, wire) = inner.key();
                    ascending(&mut expr_previous, field);
                    match field {
                        3 => {
                            assert_eq!(wire, 2);
                            annotation.expr_path = Some(inner.string());
                        }
                        other => panic!("unknown Constraint field {other}"),
                    }
                }
                assert!(inner.done());
                annotation.text = format!("{}#{}", annotation.text, expr);
            }
            4 => {
                assert_eq!(wire, 0);
                annotation.kind = "ai-immutable".into();
                annotation.flag = cursor.varint() != 0;
            }
            // Additive field 5 (INF-PROTOBUF-01): the subject's dotted path.
            5 => {
                assert_eq!(wire, 2);
                annotation.subject_path = Some(cursor.string());
            }
            other => panic!("unknown Annotation field {other}"),
        }
    }
    annotation
}

fn decode_module(bytes: &[u8]) -> PModule {
    let mut cursor = Cursor::new(bytes);
    let mut module = PModule {
        content_hash: Vec::new(),
        total_size: 0,
        format_version: None,
        root: None,
        bindings: Vec::new(),
        producer: None,
        model: None,
        tool: None,
        provenance_entries: Vec::new(),
        annotations: Vec::new(),
        extensions: Vec::new(),
    };
    let mut previous = 0u32;
    while !cursor.done() {
        let (field, wire) = cursor.key();
        ascending(&mut previous, field);
        match field {
            1 => {
                assert_eq!(wire, 2);
                module.content_hash = cursor.bytes().to_vec();
            }
            2 => {
                assert_eq!(wire, 0);
                module.total_size = cursor.varint();
            }
            3 => {
                assert_eq!(wire, 2);
                module.root = Some(decode_value(cursor.bytes()));
            }
            4 => {
                assert_eq!(wire, 2);
                let mut binding = Cursor::new(cursor.bytes());
                let (name_field, name_wire) = binding.key();
                assert_eq!((name_field, name_wire), (1, 2));
                let name = binding.string();
                let (value_field, value_wire) = binding.key();
                assert_eq!((value_field, value_wire), (2, 2));
                let value = decode_value(binding.bytes());
                assert!(binding.done());
                module.bindings.push(PBinding { name, value });
            }
            5 => {
                assert_eq!(wire, 2);
                let mut prov = Cursor::new(cursor.bytes());
                let mut prov_previous = 0u32;
                while !prov.done() {
                    let (prov_field, prov_wire) = prov.key();
                    ascending(&mut prov_previous, prov_field);
                    match prov_field {
                        1 => {
                            assert_eq!(prov_wire, 2);
                            module.producer = Some(prov.string());
                        }
                        2 => {
                            assert_eq!(prov_wire, 0);
                            prov.varint();
                        }
                        3 => {
                            assert_eq!(prov_wire, 2);
                            module.model = Some(prov.string());
                        }
                        4 => {
                            assert_eq!(prov_wire, 2);
                            module.tool = Some(prov.string());
                        }
                        5 => {
                            assert_eq!(prov_wire, 2);
                            let parent = prov.bytes();
                            assert_eq!(parent.len(), 32);
                        }
                        6 => {
                            assert_eq!(prov_wire, 2);
                            let mut entry = Cursor::new(prov.bytes());
                            let (key_field, key_wire) = entry.key();
                            assert_eq!((key_field, key_wire), (1, 2));
                            let key = entry.string();
                            let (value_field, value_wire) = entry.key();
                            let value = match (value_field, value_wire) {
                                (2, 2) => PValue::Text(entry.string()),
                                (3, 0) => PValue::Int(zigzag_decode(entry.varint())),
                                (4, 0) => PValue::Bool(entry.varint() != 0),
                                (5, 2) => PValue::Text(hash_hex(
                                    entry.bytes().try_into().expect("32-byte provenance hash"),
                                )),
                                other => panic!("unknown provenance value {other:?}"),
                            };
                            assert!(entry.done());
                            module.provenance_entries.push((key, value));
                        }
                        other => panic!("unknown Provenance field {other}"),
                    }
                }
            }
            6 => {
                assert_eq!(wire, 2);
                module.annotations.push(decode_annotation(cursor.bytes()));
            }
            7 => {
                assert_eq!(wire, 2);
                let mut extension = Cursor::new(cursor.bytes());
                let (tag_field, tag_wire) = extension.key();
                assert_eq!((tag_field, tag_wire), (1, 0));
                let tag = extension.varint();
                let (payload_field, payload_wire) = extension.key();
                assert_eq!((payload_field, payload_wire), (2, 2));
                let payload = extension.bytes().to_vec();
                assert!(extension.done());
                module.extensions.push((tag, payload));
            }
            // INF-PROTOBUF-03: the projection format version.
            8 => {
                assert_eq!(wire, 0);
                module.format_version = Some(cursor.varint() as u32);
            }
            other => {
                assert!(other > 8, "a new Module field starts above the known range");
                cursor.skip(wire);
            }
        }
    }
    // INF-PROTOBUF-03: the version contract, enforced by this strict v2
    // reader -- a projection with no version predates the contract and a
    // projection with another version is a newer layout; both are refused
    // instead of silently accepted.
    match module.format_version {
        None => panic!("missing format_version: the projection predates versions"),
        Some(2) => {}
        Some(other) => panic!("unsupported format_version {other}: this reader takes 2 only"),
    }
    module
}

// ---------------------------------------------------------------------------
// INF-PROTOBUF-03 helpers: a prost envelope, a top-level tag walk, and a
// `.proto` schema parser
// ---------------------------------------------------------------------------

/// The `Module` envelope as prost-generated code from the shipped
/// `.proto` file would spell it -- only the fields this test needs, so
/// prost's unknown-field skipping covers the rest. If the hand-written
/// encoder ever stopped being prost-parseable, this decode fails.
#[derive(Clone, PartialEq, prost::Message)]
struct ProstModuleEnvelope {
    #[prost(bytes, tag = "1")]
    content_hash: Vec<u8>,
    #[prost(uint64, tag = "2")]
    total_size: u64,
    #[prost(uint32, tag = "8")]
    format_version: u32,
}

/// Top-level field numbers of a projection, in wire order, by a minimal
/// tag walk (keys are varints, values are skipped by wire type).
fn top_level_fields(bytes: &[u8]) -> Vec<u32> {
    let mut fields = Vec::new();
    let mut pos = 0usize;
    let varint = |bytes: &[u8], pos: &mut usize| -> u64 {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = bytes[*pos];
            *pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return value;
            }
            shift += 7;
        }
    };
    while pos < bytes.len() {
        let key = varint(bytes, &mut pos);
        let field = (key >> 3) as u32;
        let wire = (key & 7) as u8;
        fields.push(field);
        match wire {
            0 => {
                varint(bytes, &mut pos);
            }
            1 => pos += 8,
            2 => {
                let len = varint(bytes, &mut pos) as usize;
                pos += len;
            }
            5 => pos += 4,
            other => panic!("unexpected wire type {other}"),
        }
    }
    fields
}

/// Parse a `.proto` source into the ordered schema entries it declares:
/// `(message, type, name, number, repeated, in_oneof)`. The shipped file
/// and the doc-comment block are compared as this data, so a renumber, a
/// rename, a retype or a dropped field in either one fails the
/// comparison instead of passing silently. `syntax` / `package` lines
/// are checked separately (see the agreement test); comments are not
/// wire semantics and are ignored.
fn parse_proto_schema(source: &str) -> Vec<(String, String, String, u32, bool, bool)> {
    // Normalize: one logical line per line, `//!` doc prefixes and `//`
    // comments stripped, then tokenize on whitespace and `{};=`.
    let mut text = String::new();
    for line in source.lines() {
        let line = line.trim_start();
        let line = line.strip_prefix("//!").unwrap_or(line);
        let line = line.strip_prefix(' ').unwrap_or(line);
        let line = match line.find("//") {
            Some(at) => &line[..at],
            None => line,
        };
        text.push_str(line);
        text.push('\n');
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_whitespace() || ch == '{' || ch == '}' || ch == ';' || ch == '=' {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            if ch == '{' || ch == '}' || ch == ';' || ch == '=' {
                tokens.push(ch.to_string());
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }

    enum Scope {
        Message(String),
        Oneof,
    }
    let message_path = |scopes: &[Scope]| -> String {
        scopes
            .iter()
            .filter_map(|scope| match scope {
                Scope::Message(name) => Some(name.clone()),
                Scope::Oneof => None,
            })
            .collect::<Vec<_>>()
            .join(".")
    };
    let mut entries = Vec::new();
    let mut scopes: Vec<Scope> = Vec::new();
    let mut repeated = false;
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens[i].as_str() {
            "message" => {
                let name = tokens.get(i + 1).cloned().unwrap_or_default();
                scopes.push(Scope::Message(name));
                i += 2;
            }
            "oneof" => {
                scopes.push(Scope::Oneof);
                i += 2;
            }
            "}" => {
                scopes.pop();
                i += 1;
            }
            "{" | ";" | "=" => {
                i += 1;
            }
            "repeated" => {
                repeated = true;
                i += 1;
            }
            _ => {
                // A field is `<type> <name> = <number> ;`.
                if i + 4 < tokens.len()
                    && tokens[i + 2] == "="
                    && tokens[i + 4] == ";"
                    && tokens[i + 3].chars().all(|c| c.is_ascii_digit())
                {
                    let in_oneof = matches!(scopes.last(), Some(Scope::Oneof));
                    entries.push((
                        message_path(&scopes),
                        tokens[i].clone(),
                        tokens[i + 1].clone(),
                        tokens[i + 3].parse().expect("field number"),
                        repeated,
                        in_oneof,
                    ));
                    repeated = false;
                    i += 5;
                } else {
                    // `syntax`, `package` and anything else: skip.
                    repeated = false;
                    i += 1;
                }
            }
        }
    }
    entries
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

fn fixture() -> InfinityModule {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("projection".into()));
    let port = module.push(Inode::Int(8080));
    let rate = {
        let number = module.push(Inode::Float(2.5));
        module.push(Inode::Quantity {
            value: number,
            unit: UnitTag::RequestsPerSecond,
        })
    };
    let secret = module.push(Inode::Secret(SecretBytes::from("hunter2-secret")));
    let leaked = module.push(Inode::Str("prefix hunter2-secret suffix".into()));
    let env = module.push(Inode::Env {
        name: "ACTIVE_MODE".into(),
        default: None,
    });
    let payload = b"payload".to_vec();
    let blob = module.push(Inode::Blob {
        hash: *blake3::hash(&payload).as_bytes(),
        size: payload.len() as u64,
        tainted: true,
        media_type: "text/plain".into(),
        payload: None,
    });
    let elements = module.push(Inode::Array {
        elements: vec![port, rate],
    });
    let root = module.push(Inode::Table {
        fields: vec![
            ("name".into(), name),
            ("port".into(), port),
            ("rate".into(), rate),
            ("secret".into(), secret),
            ("leaked".into(), leaked),
            ("env".into(), env),
            ("blob".into(), blob),
            ("items".into(), elements),
        ],
    });
    module.set_root(Some(root));
    module.bind("root", root);
    module.bind("port", port);
    module.annotate(root, AnnotationKind::Intent("projection fixture".into()));
    module.annotate(root, AnnotationKind::AiImmutable(true));
    module.add_extension(9, b"extension".to_vec());
    module.set_provenance(Some(Provenance {
        producer: Some("test".into()),
        timestamp_ms: 1_700_000_000_000,
        model: None,
        tool: Some("cargo test".into()),
        parent: Some([7u8; 32]),
        entries: vec![
            ProvEntry {
                key: "kind".into(),
                value: ProvValue::Text("fixture".into()),
            },
            ProvEntry {
                key: "revision".into(),
                value: ProvValue::Int(3),
            },
        ],
    }));
    module
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[test]
fn projection_round_trips_through_an_independent_reader() {
    let module = fixture();
    let bytes = to_protobuf(&module).expect("project");
    let decoded = decode_module(&bytes);

    // R2-INF-CANON-02, Option A: the envelope describes the REDACTED
    // image -- the image the projection actually projects -- so the hash
    // and size are the redacted image's, not the caller's original.
    let image = encode(&canonical_redacted(&module).expect("redact")).expect("encode");
    assert_eq!(decoded.content_hash, hash_image(&image).expect("hash"));
    assert_eq!(decoded.total_size, image.len() as u64);
    // INF-PROTOBUF-03: every projection carries format_version 2.
    assert_eq!(decoded.format_version, Some(2));

    let root = decoded.root.expect("root value");
    let PValue::Record(fields) = root else {
        panic!("the root is a table, got {root:?}");
    };
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    // The projection is built from the canonical module, so table fields come
    // out sorted by key rather than in construction order.
    assert_eq!(
        names,
        ["blob", "env", "items", "leaked", "name", "port", "rate", "secret"]
    );

    let value = |field: &str| {
        fields
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value)
            .expect("field")
    };
    assert_eq!(*value("name"), PValue::Text("projection".into()));
    assert_eq!(*value("port"), PValue::Int(8080));
    let PValue::Quantity(inner, unit) = value("rate") else {
        panic!("rate must project as a quantity");
    };
    assert_eq!(**inner, PValue::Float(2.5));
    assert_eq!(unit, "requests-per-second");
    assert_eq!(
        *value("env"),
        PValue::Env {
            name: "ACTIVE_MODE".into(),
            default: None,
        }
    );
    assert_eq!(*value("leaked"), PValue::Text(SECRET_MARKER.into()));
    match value("blob") {
        PValue::Blob {
            hash,
            size,
            media_type,
            tainted,
        } => {
            assert_eq!(hash.as_slice(), blake3::hash(b"payload").as_bytes());
            assert_eq!(*size, 7);
            assert_eq!(media_type, SECRET_MARKER, "a tainted blob hides its type");
            assert!(*tainted);
        }
        other => panic!("blob projected as {other:?}"),
    }
    let PValue::List(items) = value("items") else {
        panic!("items must project as a list");
    };
    assert_eq!(items.len(), 2);

    assert_eq!(decoded.bindings.len(), 2);
    let binding = |name: &str| {
        decoded
            .bindings
            .iter()
            .find(|binding| binding.name == name)
            .map(|binding| &binding.value)
            .expect("binding")
    };
    assert_eq!(*binding("port"), PValue::Int(8080));
    assert!(matches!(binding("root"), PValue::Record(_)));

    assert_eq!(decoded.annotations.len(), 2);
    assert!(decoded
        .annotations
        .iter()
        .any(|annotation| annotation.kind == "ai-immutable" && annotation.flag));
    assert!(decoded.annotations.iter().any(|annotation| {
        annotation.kind == "intent" && annotation.text == "projection fixture"
    }));
    // INF-PROTOBUF-01: both fixture annotations sit on the root, whose path
    // is the empty string -- present, not omitted.
    assert!(decoded
        .annotations
        .iter()
        .all(|annotation| { annotation.subject_path.as_deref() == Some("") }));

    assert_eq!(decoded.extensions, vec![(9u64, b"extension".to_vec())]);
    assert_eq!(decoded.producer.as_deref(), Some("test"));
    // INF-PROTOBUF-02: the fixture carries model None and tool
    // Some("cargo test") -- presence, not just value, is asserted.
    assert_eq!(decoded.model, None);
    assert_eq!(decoded.tool.as_deref(), Some("cargo test"));
    assert_eq!(
        decoded.provenance_entries,
        vec![
            ("kind".to_string(), PValue::Text("fixture".into())),
            ("revision".to_string(), PValue::Int(3)),
        ]
    );
}

#[test]
fn projection_is_deterministic() {
    let module = fixture();
    let first = to_protobuf(&module).expect("project");
    let second = to_protobuf(&module).expect("project");
    assert_eq!(first, second);
}

#[test]
fn projection_never_contains_secret_material() {
    let module = fixture();
    let bytes = to_protobuf(&module).expect("project");
    let needle = b"hunter2-secret";
    assert!(
        !bytes.windows(needle.len()).any(|window| window == needle),
        "the secret literal appears in the projection"
    );
    assert!(
        bytes
            .windows(SECRET_MARKER.len())
            .any(|window| window == SECRET_MARKER.as_bytes()),
        "the projected value must be the redaction marker"
    );

    // The same guarantee on the JSON side, which is the other export path.
    #[cfg(feature = "json")]
    {
        let json = to_redacted_json(&module).expect("project");
        assert!(
            !json.contains("hunter2-secret"),
            "the secret literal appears in the JSON projection: {json}"
        );
        assert!(json.contains(SECRET_MARKER), "the marker must be present");
    }
}

#[test]
fn projection_reports_an_empty_module_without_a_root() {
    let bytes = to_protobuf(&InfinityModule::new()).expect("project");
    let decoded = decode_module(&bytes);
    // INF-PROTOBUF-03: even the empty module carries the version.
    assert_eq!(decoded.format_version, Some(2));
    assert!(decoded.root.is_none());
    assert!(decoded.bindings.is_empty());
    assert!(decoded.extensions.is_empty());
    assert_eq!(
        decoded.total_size,
        encode(&InfinityModule::new()).unwrap().len() as u64
    );
}

#[test]
fn projection_of_a_cyclic_module_is_refused() {
    let mut module = InfinityModule::new();
    let a = module.push(Inode::Int(1));
    let b = module.push(Inode::Ref(a));
    *module.node_mut(a).unwrap() = Inode::Ref(b);
    module.set_root(Some(b));
    let error = to_protobuf(&module).expect_err("a cycle cannot be projected");
    assert_eq!(error.code(), "infinity/cycle");
}

#[test]
fn readers_skip_unknown_fields() {
    // Forward compatibility: append a field this version does not know about
    // and the reader must skip it instead of failing.
    let module = fixture();
    let mut bytes = to_protobuf(&module).expect("project");
    // field 99, wire type 2 (length-delimited), body "future".
    // The tag is `(99 << 3) | 2 == 794`, which needs a two-byte varint.
    bytes.extend_from_slice(&[0x9a, 0x06]);
    bytes.push(6);
    bytes.extend_from_slice(b"future");
    let decoded = decode_module(&bytes);
    assert!(decoded.root.is_some());
}

#[test]
fn projection_is_canonical_for_logically_equal_modules() {
    // Same content, different construction order: one AINF image, one
    // projection. This is what makes the bytes usable for caching and diffs.
    let mut first = InfinityModule::new();
    let z = first.push(Inode::Int(1));
    let a = first.push(Inode::Int(2));
    let root = first.push(Inode::Table {
        fields: vec![("z".into(), z), ("a".into(), a)],
    });
    first.set_root(Some(root));
    first.bind("beta", a);
    first.bind("alpha", z);
    first.add_extension(20, b"two".to_vec());
    first.add_extension(10, b"one".to_vec());
    first.annotate(root, AnnotationKind::AiImmutable(true));
    first.annotate(root, AnnotationKind::Intent("note".into()));

    let mut second = InfinityModule::new();
    let z = second.push(Inode::Int(1));
    let a = second.push(Inode::Int(2));
    let root = second.push(Inode::Table {
        fields: vec![("a".into(), a), ("z".into(), z)],
    });
    second.set_root(Some(root));
    second.bind("alpha", z);
    second.bind("beta", a);
    second.add_extension(10, b"one".to_vec());
    second.add_extension(20, b"two".to_vec());
    second.annotate(root, AnnotationKind::Intent("note".into()));
    second.annotate(root, AnnotationKind::AiImmutable(true));

    assert_eq!(
        encode(&first).unwrap(),
        encode(&second).unwrap(),
        "the AINF images must agree"
    );
    assert_eq!(
        to_protobuf(&first).unwrap(),
        to_protobuf(&second).unwrap(),
        "equal modules must project to equal bytes"
    );

    let decoded = decode_module(&to_protobuf(&first).unwrap());
    let names: Vec<&str> = decoded
        .bindings
        .iter()
        .map(|binding| binding.name.as_str())
        .collect();
    assert_eq!(names, ["alpha", "beta"]);
    let tags: Vec<u64> = decoded.extensions.iter().map(|(tag, _)| *tag).collect();
    assert_eq!(tags, [10, 20]);
}

#[test]
fn projection_handles_scalar_extremes() {
    let mut module = InfinityModule::new();
    let min = module.push(Inode::Int(i64::MIN));
    let max = module.push(Inode::Int(i64::MAX));
    let nan = module.push(Inode::Float(f64::NAN));
    let zero = module.push(Inode::Float(-0.0));
    let empty = module.push(Inode::Str(String::new()));
    let root = module.push(Inode::Array {
        elements: vec![min, max, nan, zero, empty],
    });
    module.set_root(Some(root));

    let decoded = decode_module(&to_protobuf(&module).expect("project"));
    let PValue::List(items) = decoded.root.expect("root") else {
        panic!("the root is an array");
    };
    assert_eq!(items[0], PValue::Int(i64::MIN));
    assert_eq!(items[1], PValue::Int(i64::MAX));
    match items[2] {
        PValue::Float(value) => assert!(value.is_nan(), "NaN survives the wire"),
        ref other => panic!("expected a float, got {other:?}"),
    }
    match items[3] {
        PValue::Float(value) => assert_eq!(
            value.to_bits(),
            0.0f64.to_bits(),
            "-0.0 is canonicalized to +0.0"
        ),
        ref other => panic!("expected a float, got {other:?}"),
    }
    assert_eq!(items[4], PValue::Text(String::new()));
}

#[test]
fn projection_refuses_an_extension_that_copies_a_secret() {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("hunter2-secret")));
    module.set_root(Some(secret));
    module.add_extension(7, b"note hunter2-secret note".to_vec());
    let error = to_protobuf(&module).expect_err("a secret copy must not leave");
    assert_eq!(error.code(), "infinity/encode");
    assert!(
        error.to_string().contains("extension payload"),
        "the message must name the reason, got {error}"
    );
}

#[test]
fn projection_refuses_an_extension_that_copies_a_non_utf8_secret() {
    // `SecretBytes::new` accepts arbitrary bytes. The extension check must
    // compare the raw bytes: a lossy UTF-8 conversion would never match the
    // copy and the projection would leak it.
    let raw = vec![0xff, 0xfe, 0x00, 0x41];
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(raw.clone())));
    module.set_root(Some(secret));
    module.add_extension(7, raw.clone());
    let error = to_protobuf(&module).expect_err("a raw secret copy must not leave");
    assert_eq!(error.code(), "infinity/encode");
    assert!(error.to_string().contains("extension payload"));

    // The same bytes embedded after an unrelated payload are still refused, and
    // for the same reason: the scan is a byte scan, not a text match.
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(raw.clone())));
    module.set_root(Some(secret));
    module.add_extension(7, b"prefix".to_vec());
    module.add_extension(8, [b"padding".as_slice(), &raw].concat());
    let error = to_protobuf(&module).expect_err("embedded raw copy is refused");
    assert_eq!(error.code(), "infinity/encode");
    assert!(error.to_string().contains("extension payload"));
}

#[test]
fn projection_renders_the_canonical_envelope() {
    // A module with an unreachable node: the canonical image drops it, and the
    // projection must describe what the image actually contains.
    let mut module = fixture();
    let stray = module.push(Inode::Int(999));
    module.annotate(stray, AnnotationKind::Intent("stray".into()));
    let bytes = to_protobuf(&module).expect("project");
    let decoded = decode_module(&bytes);
    // R2-INF-CANON-02, Option A: the envelope describes the REDACTED
    // image -- the image the projection actually projects. (The stray
    // node is dropped by canonicalization either way, as before.)
    let image = encode(&canonical_redacted(&module).expect("redact")).expect("encode");
    assert_eq!(decoded.content_hash, hash_image(&image).expect("hash"));

    // Bindings project as a name -> value map, not as nodes.
    let mut names: Vec<&str> = decoded
        .bindings
        .iter()
        .map(|binding| binding.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["port", "root"]);
}

#[test]
fn short_secrets_are_redacted_in_metadata_text() {
    // Redaction is unconditional, including for one- and two-byte secrets.
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Str("hello".into()));
    let secret = module.push(Inode::Secret(SecretBytes::from("xy")));
    let root = module.push(Inode::Table {
        fields: vec![("k".into(), value), ("s".into(), secret)],
    });
    module.set_root(Some(root));
    module.annotate(root, AnnotationKind::Intent("carries xy inside".into()));
    let text = intents(&module, root);
    assert!(
        text.iter().all(|line| !line.contains("xy")),
        "a two-byte secret must not survive in intent text: {text:?}"
    );
    assert!(text.iter().any(|line| line.contains(SECRET_MARKER)));
}

#[cfg(feature = "json")]
#[test]
fn taint_follows_references_in_interpolations() {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from("hunter2-secret")));
    let reference = module.push(Inode::Ref(secret));
    let text = module.push(Inode::Interpolate {
        parts: vec![
            InterpPart::Literal("prefix ".into()),
            InterpPart::Expr(reference),
        ],
    });
    let root = module.push(Inode::Table {
        fields: vec![("t".into(), text)],
    });
    module.set_root(Some(root));

    let json = to_redacted_json(&module).expect("project");
    assert!(
        json.contains(SECRET_MARKER),
        "a reference to a secret taints the interpolation: {json}"
    );
    assert!(!json.contains("prefix"), "no literal prefix survives");
}

/// A deep chain is refused at the protobuf encoder's work budget, not
/// aborted: the projection walk is iterative (INF-INTEROP-08) and the
/// ceiling is the codec's 4096, so a 300-deep chain renders now -- the
/// refusal moved to where the encoder's copying work trips
/// `MAX_PROTOBUF_WORK` (64 MiB). A 2000-deep chain is past that boundary
/// (a single-field Record chain renders to 1914 and trips at 1915,
/// measured INF-INTEROP-08) and is refused cleanly with `infinity/limit`.
#[test]
fn a_deep_projection_is_refused_not_aborted() {
    use active_infinity::{InfinityModule, Inode};

    let mut module = InfinityModule::new();
    let mut current = module.push(Inode::Int(1));
    for index in 0..2000 {
        current = module.push(Inode::Table {
            fields: vec![(format!("f{index}"), current)],
        });
    }
    module.set_root(Some(current));
    let error = active_infinity::protobuf::to_protobuf(&module)
        .expect_err("a 2000-deep chain exceeds the protobuf work budget");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    match error {
        active_infinity::Error::Limit { kind, limit } => {
            assert_eq!(kind, "protobuf work bytes", "{error}");
            assert_eq!(limit, 64 << 20, "{error}");
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
}

/// A wide projection costs one copy per field: a table of many large strings
/// exceeds the copying budget and is refused instead of stalling.
#[test]
fn a_wide_projection_charges_its_copies() {
    use active_infinity::{InfinityModule, Inode};

    let payload = "x".repeat(64 << 10);
    let mut module = InfinityModule::new();
    let text = module.push(Inode::Str(payload));
    let fields: Vec<(String, active_infinity::NodeId)> = (0..1500)
        .map(|index| (format!("f{index:04}"), text))
        .collect();
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    let error = active_infinity::protobuf::to_protobuf(&module)
        .expect_err("the copies exceed the work ceiling");
    assert_eq!(error.code(), "infinity/limit", "{error}");
}

/// INF-INTEROP-06: an `Env` default travels in Protobuf as additive field
/// 2 of `message Env`, as a nested `Value` -- the same recursive
/// projection JSON renders, checked here by the independent wire reader.
#[test]
fn env_default_encodes_as_field_two() {
    let mut module = InfinityModule::new();
    let default = module.push(Inode::Int(7));
    let env = module.push(Inode::Env {
        name: "ACTIVE_MODE".into(),
        default: Some(default),
    });
    module.set_root(Some(env));
    let bytes = to_protobuf(&module).expect("a legal module must project");
    let decoded = decode_module(&bytes);
    assert_eq!(
        decoded.root,
        Some(PValue::Env {
            name: "ACTIVE_MODE".into(),
            default: Some(Box::new(PValue::Int(7))),
        }),
        "the Env default must decode as a nested value"
    );
}

/// INF-INTEROP-06: a secret default is redacted in Protobuf exactly as in
/// JSON -- the marker, never the plaintext -- and the secret bytes appear
/// nowhere in the wire bytes.
#[test]
fn env_with_secret_default_redacts_in_protobuf() {
    const SECRET: &str = "env-default-secret-canary";
    let mut module = InfinityModule::new();
    let default = module.push(Inode::Secret(SecretBytes::from(SECRET)));
    let env = module.push(Inode::Env {
        name: "TOKEN".into(),
        default: Some(default),
    });
    module.set_root(Some(env));
    let bytes = to_protobuf(&module).expect("a legal module must project");
    assert!(
        !bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()),
        "a secret default must never reach the wire bytes"
    );
    let decoded = decode_module(&bytes);
    assert_eq!(
        decoded.root,
        Some(PValue::Env {
            name: "TOKEN".into(),
            default: Some(Box::new(PValue::Text(SECRET_MARKER.to_string()))),
        }),
        "a secret default must project as the marker"
    );
}

/// INF-PROTOBUF-01: annotation subjects and constraint exprs carry dotted
/// paths a protobuf-only consumer can resolve -- the bare node id alone
/// names nothing outside the AINF image.
#[test]
fn annotation_subjects_carry_resolvable_dotted_paths() {
    let mut module = InfinityModule::new();
    let port = module.push(Inode::Int(8080));
    let enabled = module.push(Inode::Bool(true));
    let server = module.push(Inode::Table {
        fields: vec![("port".into(), port), ("enabled".into(), enabled)],
    });
    // A field name containing a literal dot: the path must escape it, so the
    // spelling still resolves through `resolve_path`.
    let dotted = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![("server".into(), server), ("a.b".into(), dotted)],
    });
    module.set_root(Some(root));
    // A node reachable only through a binding.
    let cfg = module.push(Inode::Int(2));
    module.bind("cfg", cfg);
    // A node reachable from nothing but its own annotation.
    let stray = module.push(Inode::Int(7));

    module.annotate(port, AnnotationKind::AiImmutable(true));
    module.annotate(server, AnnotationKind::Intent("the server table".into()));
    module.annotate(
        server,
        AnnotationKind::Constraint {
            source: "port > 0".into(),
            expr: enabled,
        },
    );
    module.annotate(root, AnnotationKind::AiImmutable(false));
    module.annotate(dotted, AnnotationKind::Intent("dotted field".into()));
    module.annotate(cfg, AnnotationKind::Intent("bound only".into()));
    module.annotate(stray, AnnotationKind::Intent("stray".into()));

    let bytes = to_protobuf(&module).expect("project");
    let decoded = decode_module(&bytes);
    assert_eq!(decoded.annotations.len(), 7);

    // Each decoded annotation is correlated back to the node it was
    // attached to by its kind and text/flag, and its path must be the
    // dotted path of that node. A non-empty path must resolve to that node
    // through the codebase's own path resolver; the empty path is the
    // module root itself, which `resolve_path` has no spelling for.
    let check = |kind: &str, text: &str, flag: bool, node: NodeId, path: Option<&str>| {
        let annotation = decoded
            .annotations
            .iter()
            .find(|annotation| {
                annotation.kind == kind && annotation.text == text && annotation.flag == flag
            })
            .unwrap_or_else(|| panic!("missing annotation {kind} {text}"));
        assert_eq!(
            annotation.subject_path.as_deref(),
            path,
            "subject_path for {kind} {text}"
        );
        if let Some(path) = path {
            if !path.is_empty() {
                assert_eq!(
                    resolve_path(&module, path),
                    Some(node),
                    "path {path} must resolve to its subject"
                );
            }
        }
    };
    check("ai-immutable", "", true, port, Some("server.port"));
    check("intent", "the server table", false, server, Some("server"));
    check("ai-immutable", "", false, root, Some(""));
    check("intent", "dotted field", false, dotted, Some("a\\.b"));
    check("intent", "bound only", false, cfg, Some("cfg"));
    check("intent", "stray", false, stray, None);

    let constraint = decoded
        .annotations
        .iter()
        .find(|annotation| annotation.kind == "constraint")
        .expect("constraint annotation");
    assert_eq!(constraint.subject_path.as_deref(), Some("server"));
    assert_eq!(constraint.expr_path.as_deref(), Some("server.enabled"));
    assert_eq!(
        resolve_path(&module, "server.enabled"),
        Some(enabled),
        "the constraint expr path must resolve to its expr"
    );
}

/// INF-PROTOBUF-02: provenance `None` vs `Some("")` must not project to
/// identical bytes -- the optional strings were emitted as `unwrap_or("")`,
/// which falsified the documented injectivity claim. `None` omits the
/// field; `Some`, even when empty, emits it.
#[test]
fn provenance_none_and_empty_string_project_differently() {
    fn module_with(
        producer: Option<&str>,
        model: Option<&str>,
        tool: Option<&str>,
    ) -> InfinityModule {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(1));
        module.set_root(Some(root));
        module.set_provenance(Some(Provenance {
            producer: producer.map(str::to_owned),
            timestamp_ms: 1_700_000_000_000,
            model: model.map(str::to_owned),
            tool: tool.map(str::to_owned),
            parent: None,
            entries: Vec::new(),
        }));
        module
    }

    // model: None omits field 3, Some("") emits an empty field 3.
    let none_bytes = to_protobuf(&module_with(Some("p"), None, Some("t"))).expect("project");
    let empty_bytes = to_protobuf(&module_with(Some("p"), Some(""), Some("t"))).expect("project");
    assert_ne!(
        none_bytes, empty_bytes,
        "model None vs Some(\"\") must project differently"
    );
    assert_eq!(decode_module(&none_bytes).model, None);
    assert_eq!(decode_module(&empty_bytes).model.as_deref(), Some(""));

    // tool: None omits field 4, Some("") emits an empty field 4.
    let none_bytes = to_protobuf(&module_with(Some("p"), Some("m"), None)).expect("project");
    let empty_bytes = to_protobuf(&module_with(Some("p"), Some("m"), Some(""))).expect("project");
    assert_ne!(
        none_bytes, empty_bytes,
        "tool None vs Some(\"\") must project differently"
    );
    assert_eq!(decode_module(&none_bytes).tool, None);
    assert_eq!(decode_module(&empty_bytes).tool.as_deref(), Some(""));

    // producer: None omits field 1. `Some("")` never reaches the
    // projection -- the canonical encoder refuses an empty producer -- so
    // the refusal itself is asserted, with its exact message.
    let none_bytes = to_protobuf(&module_with(None, Some("m"), Some("t"))).expect("project");
    assert_eq!(decode_module(&none_bytes).producer, None);
    let err = to_protobuf(&module_with(Some(""), Some("m"), Some("t")))
        .expect_err("producer Some(\"\") is refused upstream");
    assert!(
        format!("{err:?}").contains("empty provenance producer"),
        "the refusal must name the empty producer: {err:?}"
    );

    // A non-empty value still round-trips for all three fields.
    let decoded = decode_module(
        &to_protobuf(&module_with(Some("p"), Some("m"), Some("t"))).expect("project"),
    );
    assert_eq!(decoded.producer.as_deref(), Some("p"));
    assert_eq!(decoded.model.as_deref(), Some("m"));
    assert_eq!(decoded.tool.as_deref(), Some("t"));
}

/// INF-PROTOBUF-03: the projection format version. Field 8, always
/// emitted last, value 1 -- and it does not change `content_hash`, which
/// covers the canonical AINF image, not the projection: the same module
/// hashes identically with and without the field (the field adds exactly
/// two bytes, tag 0x40 and value 0x02, to the projection).
#[test]
fn projection_carries_format_version_two() {
    for module in [fixture(), InfinityModule::new()] {
        let bytes = to_protobuf(&module).expect("project");
        let decoded = decode_module(&bytes);
        assert_eq!(decoded.format_version, Some(2));
        assert!(
            bytes.ends_with(&[0x40, 0x02]),
            "field 8 (tag 0x40) with value 2 must be the last field"
        );
        // The version field lives only in the projection: the content hash
        // is the hash of the AINF image, so it is unchanged by the field.
        // R2-INF-CANON-02, Option A: the envelope describes the REDACTED
        // image -- the image the projection actually projects.
        let image = encode(&canonical_redacted(&module).expect("redact")).expect("encode");
        assert_eq!(decoded.content_hash, hash_image(&image).expect("hash"));
        assert_eq!(decoded.total_size, image.len() as u64);
    }
}

/// R2-INF-CANON-02 rework 3 F3: a projection of a substring-label module
/// carries version 2 and is distinguishable from a version-1 envelope:
/// its `content_hash`/`total_size` describe the REDACTED image, whose
/// bytes differ from the caller's original whenever a label contains a
/// secret -- so the envelope hash differs from the original image's hash
/// while matching the redacted image's. A consumer comparing against the
/// original image sees version 2 and knows the envelope is not the
/// original.
#[test]
fn projection_of_a_substring_label_module_carries_version_two_and_the_redacted_hash() {
    let secret = "hunter2-secret";
    let mut module = InfinityModule::new();
    let pw = module.push(Inode::Secret(SecretBytes::from(secret)));
    let value = module.push(Inode::Int(1));
    let root = module.push(Inode::Table {
        fields: vec![(format!("field-{secret}"), value), ("pw".to_string(), pw)],
    });
    module.set_root(Some(root));
    let original = encode(&module).expect("the substring-label module encodes");
    let bytes = to_protobuf(&module).expect("project");
    let decoded = decode_module(&bytes);
    assert_eq!(decoded.format_version, Some(2));
    assert!(
        bytes.ends_with(&[0x40, 0x02]),
        "field 8 (tag 0x40) with value 2 must be the last field"
    );
    let redacted = encode(&canonical_redacted(&module).expect("redact")).expect("encode");
    assert_ne!(
        redacted, original,
        "the redacted image differs from the original"
    );
    assert_eq!(decoded.content_hash, hash_image(&redacted).expect("hash"));
    assert_eq!(decoded.total_size, redacted.len() as u64);
    assert_ne!(
        decoded.content_hash,
        hash_image(&original).expect("hash"),
        "a version-2 envelope must not hash the original image"
    );
}

/// INF-PROTOBUF-03: a newer layout is refused, not silently accepted --
/// the strict v2 reader panics on a version it does not understand.
#[test]
#[should_panic(expected = "unsupported format_version")]
fn unknown_protobuf_format_version_is_refused() {
    let mut bytes = to_protobuf(&fixture()).expect("project");
    assert!(
        bytes.ends_with(&[0x40, 0x02]),
        "field 8 with value 2 must be the last field"
    );
    let last = bytes.len() - 1;
    bytes[last] = 0x03;
    decode_module(&bytes);
}

/// INF-PROTOBUF-03: a projection with no version predates the contract
/// and is refused by a reader that requires it.
#[test]
#[should_panic(expected = "missing format_version")]
fn projection_without_a_format_version_is_refused() {
    let mut bytes = to_protobuf(&fixture()).expect("project");
    assert!(
        bytes.ends_with(&[0x40, 0x02]),
        "field 8 with value 2 must be the last field"
    );
    bytes.truncate(bytes.len() - 2);
    decode_module(&bytes);
}

/// INF-PROTOBUF-03: the shipped `.proto` file agrees with the schema in
/// the `protobuf` doc comment, and the encoder emits exactly the fields
/// that schema declares -- so a prost consumer generating from the file
/// reads what the encoder writes, with nothing hand-copied in between.
#[test]
fn shipped_proto_agrees_with_the_documented_schema_and_the_encoder() {
    let shipped = include_str!("../proto/active/infinity/v1/module.proto");
    assert!(shipped.contains("syntax = \"proto3\";"));
    assert!(shipped.contains("package active.infinity.v1;"));
    assert!(shipped.contains("format_version"));
    assert!(shipped.contains("MUST refuse"));
    let documented = include_str!("../src/protobuf.rs");
    let block = documented
        .split("```proto")
        .nth(1)
        .expect("one ```proto block in src/protobuf.rs")
        .split("```")
        .next()
        .expect("the ```proto block closes");
    assert!(block.contains("syntax = \"proto3\";"));
    assert!(block.contains("package active.infinity.v1;"));
    let schema = parse_proto_schema(shipped);
    assert_eq!(
        schema,
        parse_proto_schema(block),
        "the shipped .proto file and the doc-comment schema must agree field for field"
    );
    // The schema is non-trivial and carries the version field -- guards
    // against both sides being empty or truncated and agreeing vacuously.
    assert!(
        schema.iter().any(|(message, kind, name, number, _, _)| {
            message == "Module" && kind == "uint32" && name == "format_version" && *number == 8
        }),
        "the parsed schema must carry Module.format_version = 8: {schema:?}"
    );
    assert!(
        schema.len() > 40,
        "the schema must be the whole file: {schema:?}"
    );
    // The encoder emits exactly the schema's Module fields, in order.
    let fixture_bytes = to_protobuf(&fixture()).expect("project");
    assert_eq!(
        top_level_fields(&fixture_bytes),
        [1, 2, 3, 4, 4, 5, 6, 6, 7, 8],
        "the fixture projection must carry exactly the schema's Module fields"
    );
    let empty_bytes = to_protobuf(&InfinityModule::new()).expect("project");
    assert_eq!(top_level_fields(&empty_bytes), [1, 2, 8]);
    // And prost-generated-style code parses the encoder's bytes, including
    // the new version field -- the cross-check the finding was missing.
    let envelope =
        ProstModuleEnvelope::decode(fixture_bytes.as_slice()).expect("prost decodes the envelope");
    // R2-INF-CANON-02, Option A: the envelope describes the REDACTED
    // image -- the image the projection actually projects.
    let image = encode(&canonical_redacted(&fixture()).expect("redact")).expect("encode");
    assert_eq!(envelope.content_hash, hash_image(&image).expect("hash"));
    assert_eq!(envelope.total_size, image.len() as u64);
    assert_eq!(envelope.format_version, 2);
}
