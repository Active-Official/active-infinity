//! Active Infinity's in-memory module model.
//!
//! This is the *canonical* IR: the encoder is a pure function of it, and the
//! decoder reproduces it exactly. It deliberately does **not** mirror the
//! `active-core` arena layout: the wire format is versioned independently of
//! any dependency's semver (see ADR-0002). Interop with the text language IR
//! lives in [`crate::interop`] behind the `active-core` feature.
//!
//! Structural invariants upheld by [`InfinityModule::validate_structure`]:
//!
//! - every referenced node id exists (no dangling references);
//! - table fields, binding names and array nodes are unique where required;
//! - the combined content-plus-annotation dependency graph is acyclic
//!   (Active rejects cycles before any value exists);
//! - nesting depth stays within the caller's budget, counting an
//!   annotation-expression edge exactly as a content edge does.
//!
//! Secret material is held in [`SecretBytes`], which has no `Display`,
//! `Serialize` or equality path that can reveal it; its `Debug` prints only
//! the constant `Secret(***)` (INF-08).

// The variant and field names in this module are the wire contract itself and
// are documented normatively in `docs/spec/layout.md`; per-variant rustdoc would
// duplicate that table without adding information.
#![allow(missing_docs)]

use std::collections::HashMap;
use std::fmt;

use crate::unit::UnitTag;

/// Index into the module arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u32);

impl NodeId {
    /// Sentinel for "no node".
    pub const NONE: NodeId = NodeId(u32::MAX);

    pub fn index(self) -> usize {
        self.0 as usize
    }

    pub fn is_none(self) -> bool {
        self == NodeId::NONE
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "n{}", self.0)
    }
}

/// A secret string held structurally.
///
/// The type exposes no way to read the bytes back through a public API: the
/// wire codec and the `active-core` bridge are the only in-crate readers, and
/// both are audited. There is no `Display` and no `Serialize`; `Debug` exists
/// but prints only the constant `Secret(***)`, so a secret can never leak
/// through logging or assertion output. There is no `Ord` and no `Hash`, so
/// a secret can never leak through sorting or map keys, and a secret *value*
/// can never be compared for equality (the anti-oracle rule:
/// [`SecretBytes::eq`] is always false, including for self).
///
/// One level up, the canonical ordering key *does* order tied annotation
/// subjects by `blake3(secret)` at the secret's position in the framed
/// tie-break render (`canonical::content_key_framed`, R2-INF-CANON-01):
/// a digest is order-revealing, not the bytes -- the secret bytes
/// themselves never enter a key, and the image already commits to them,
/// so the content hash is already a verifier for a caller who already
/// holds the image (that premise is load-bearing: a caller who does not
/// hold the image learns nothing from the hash alone). The key is a
/// *comparison* oracle, not just order-revealing: a mutating surface
/// that lets a caller annotate an existing secret-bearing subject, add
/// a sibling with a chosen secret, and observe the canonical bytes or
/// merely the content hash/receipt exports `H(target) < H(guess)`,
/// which recovers the 256-bit digest by bisection in ~256 probes --
/// after which the digest is an offline verifier for a low-entropy
/// secret. No in-crate service exists; any embedder that returns a
/// hash for a secret-bearing mutation is an oracle export. The
/// same premise covers the timing channel (`String::cmp` over hex
/// digests leaks prefix length). Do not treat canonical ordering as
/// secret-independent, and do not weaken canonicality to fix it.
///
/// `Clone` is the single sanctioned copy path (INF-08): [`Inode`] and
/// [`InfinityModule`] derive it, so a secret is copied whenever a module is
/// cloned, and the codec and the bridge copy it where they must. Each clone
/// is an independent allocation, zeroized on drop. There is no second
/// transcription in the encode path: the encoder reads the secret bytes
/// from the prepared nodes themselves instead of copying them into a
/// separate table. The redaction scan is the one other place that holds
/// copies — it must hold the literals to search for them in prose
/// (`interop::secret_literals`, `interop::secret_texts`,
/// `canonical::storage_secret_texts`) — transient, and dropped when the
/// scan ends.
///
/// That rule lives at the *value* level only. One level up, [`Inode`] and
/// [`InfinityModule`] compare secrets by presence only — a secret node equals
/// another secret node regardless of content — so node equality and module
/// equality agree (INF-07). Presence-only equality reveals nothing beyond the
/// node kind, which is already public via [`Inode::kind`], so it cannot
/// become a guessing oracle.
#[derive(Clone)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wrap raw bytes as a secret.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        SecretBytes(bytes.into())
    }

    /// Number of bytes — length is not secret material and is used by
    /// budgets and diagnostics.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Read the raw bytes. Crate-internal: only the audited codec and the
    /// `active-core` bridge call this. There is no public unlock API.
    pub(crate) fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

impl PartialEq for SecretBytes {
    /// Anti-oracle: a secret value never equals anything, including itself.
    ///
    /// This is the value-level rule only. [`Inode`] compares secret *nodes*
    /// by presence (see `node_eq`), and [`InfinityModule`] compares
    /// modules the same way, so no equality in this crate ever looks at
    /// secret bytes.
    fn eq(&self, _other: &Self) -> bool {
        false
    }
}

impl From<&str> for SecretBytes {
    fn from(value: &str) -> Self {
        SecretBytes(value.as_bytes().to_vec())
    }
}

impl Drop for SecretBytes {
    /// Overwrite the backing buffer before it is freed.
    ///
    /// The allocator hands a freed block to the next allocation, so without this
    /// a secret survives in the heap (and in a core dump) after the module that
    /// held it is dropped. `zeroize` writes through a volatile fence, so the
    /// store cannot be elided the way a plain `fill(0)` can. A clone that was
    /// copied elsewhere is its own allocation and is zeroed when it is dropped;
    /// this is not a substitute for not copying secrets.
    ///
    /// The whole allocation is zeroed, spare capacity included (INF-08): the
    /// pinned `zeroize` 1.9.1 `Vec` impl zeroes `spare_capacity_mut()` before
    /// the elements, so the audit's "zeroize covers `len` only" premise does
    /// not hold for this dependency — that sub-issue was not reproduced. The
    /// behaviour is load-bearing here and is guarded by
    /// `tests/inf08_secrets_tests.rs` (`drop_zeroizes_spare_capacity`), which
    /// fails if spare capacity ever survives a drop again. The one thing
    /// `zeroize` cannot undo is a copy made by an earlier reallocation of the
    /// same buffer, which is why nothing in this crate ever grows a
    /// `SecretBytes` after construction.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

impl From<String> for SecretBytes {
    fn from(value: String) -> Self {
        SecretBytes(value.into_bytes())
    }
}

/// Binary operators, with permanent wire codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

impl BinOp {
    pub const fn code(self) -> u32 {
        match self {
            BinOp::Add => 0,
            BinOp::Sub => 1,
            BinOp::Mul => 2,
            BinOp::Div => 3,
            BinOp::Eq => 4,
            BinOp::Ne => 5,
            BinOp::Lt => 6,
            BinOp::Le => 7,
            BinOp::Gt => 8,
            BinOp::Ge => 9,
            BinOp::And => 10,
            BinOp::Or => 11,
        }
    }

    pub const fn from_code(code: u32) -> Option<Self> {
        let op = match code {
            0 => BinOp::Add,
            1 => BinOp::Sub,
            2 => BinOp::Mul,
            3 => BinOp::Div,
            4 => BinOp::Eq,
            5 => BinOp::Ne,
            6 => BinOp::Lt,
            7 => BinOp::Le,
            8 => BinOp::Gt,
            9 => BinOp::Ge,
            10 => BinOp::And,
            11 => BinOp::Or,
            _ => return None,
        };
        Some(op)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            BinOp::Add => "+",
            BinOp::Sub => "-",
            BinOp::Mul => "*",
            BinOp::Div => "/",
            BinOp::Eq => "==",
            BinOp::Ne => "!=",
            BinOp::Lt => "<",
            BinOp::Le => "<=",
            BinOp::Gt => ">",
            BinOp::Ge => ">=",
            BinOp::And => "and",
            BinOp::Or => "or",
        }
    }
}

/// Unary operators, with permanent wire codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    Neg,
    Not,
}

impl UnOp {
    pub const fn code(self) -> u32 {
        match self {
            UnOp::Neg => 0,
            UnOp::Not => 1,
        }
    }

    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(UnOp::Neg),
            1 => Some(UnOp::Not),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            UnOp::Neg => "-",
            UnOp::Not => "!",
        }
    }
}

/// Semantic tag for a multi-line string block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SemanticTag {
    Prompt,
    Policy,
    Template,
}

impl SemanticTag {
    pub const fn code(self) -> u32 {
        match self {
            SemanticTag::Prompt => 0,
            SemanticTag::Policy => 1,
            SemanticTag::Template => 2,
        }
    }

    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(SemanticTag::Prompt),
            1 => Some(SemanticTag::Policy),
            2 => Some(SemanticTag::Template),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            SemanticTag::Prompt => "prompt",
            SemanticTag::Policy => "policy",
            SemanticTag::Template => "template",
        }
    }
}

/// One interpolation part.
#[derive(Clone, PartialEq)]
pub enum InterpPart {
    Literal(String),
    Expr(NodeId),
}

impl fmt::Debug for InterpPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InterpPart::Literal(text) => write!(f, "Literal(<{} bytes>)", text.len()),
            InterpPart::Expr(id) => write!(f, "Expr({id})"),
        }
    }
}

/// A runtime constraint attached to a node (`@constraint` predicates and
/// schema bounds).
#[derive(Clone, PartialEq)]
pub enum Constraint {
    MinMax { min: Option<i64>, max: Option<i64> },
    Enum(Vec<String>),
    Pattern(String),
    Odd,
    Custom(String),
}

impl fmt::Debug for Constraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Constraint::MinMax { min, max } => {
                write!(f, "MinMax {{ min: {min:?}, max: {max:?} }}")
            }
            Constraint::Enum(values) => write!(f, "Enum(<{} values>)", values.len()),
            Constraint::Pattern(_) => f.write_str("Pattern(<redacted>)"),
            Constraint::Odd => f.write_str("Odd"),
            Constraint::Custom(_) => f.write_str("Custom(<redacted>)"),
        }
    }
}

/// Declared value type of a schema field.
#[derive(Clone, PartialEq)]
pub enum TypeSpec {
    Null,
    Bool,
    Int,
    Float,
    String,
    Duration,
    Bytes,
    Table { closed: bool },
    Enum(Vec<String>),
    Secret,
    Any,
    Blob,
}

impl fmt::Debug for TypeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TypeSpec::Table { closed } => write!(f, "Table {{ closed: {closed} }}"),
            TypeSpec::Enum(values) => write!(f, "Enum(<{} values>)", values.len()),
            other => f.write_str(other.name().as_str()),
        }
    }
}

impl TypeSpec {
    pub const fn code(&self) -> u32 {
        match self {
            TypeSpec::Null => 0,
            TypeSpec::Bool => 1,
            TypeSpec::Int => 2,
            TypeSpec::Float => 3,
            TypeSpec::String => 4,
            TypeSpec::Duration => 5,
            TypeSpec::Bytes => 6,
            TypeSpec::Table { .. } => 7,
            TypeSpec::Enum(_) => 8,
            TypeSpec::Secret => 9,
            TypeSpec::Any => 10,
            TypeSpec::Blob => 11,
        }
    }

    /// Human-readable name for diagnostics (mirrors `active-core`).
    pub fn name(&self) -> String {
        match self {
            TypeSpec::Null => "Null".into(),
            TypeSpec::Bool => "Bool".into(),
            TypeSpec::Int => "Int".into(),
            TypeSpec::Float => "Float".into(),
            TypeSpec::String => "String".into(),
            TypeSpec::Duration => "Duration".into(),
            TypeSpec::Bytes => "Bytes".into(),
            TypeSpec::Table { closed } => {
                if *closed {
                    "Table(closed)".into()
                } else {
                    "Table".into()
                }
            }
            // Members are not echoed: a type may carry a copy of a secret, and
            // `name()` is a diagnostics string.
            TypeSpec::Enum(values) => format!("Enum(<{} values>)", values.len()),
            TypeSpec::Secret => "Secret".into(),
            TypeSpec::Any => "Any".into(),
            TypeSpec::Blob => "Blob".into(),
        }
    }
}

/// A structural patch operation.
#[derive(Clone, PartialEq)]
pub enum PatchOp {
    Set { path: String, value: NodeId },
    Remove { path: String },
    Rename { from: String, to: String },
}

impl fmt::Debug for PatchOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PatchOp::Set { value, .. } => write!(f, "Set {{ path: <redacted>, value: {value} }}"),
            PatchOp::Remove { .. } => f.write_str("Remove { path: <redacted> }"),
            PatchOp::Rename { .. } => f.write_str("Rename { from: <redacted>, to: <redacted> }"),
        }
    }
}

/// One schema field's constraints.
#[derive(Clone, PartialEq)]
pub struct SchemaFieldSpec {
    pub typ: TypeSpec,
    pub min: Option<NodeId>,
    pub max: Option<NodeId>,
    pub min_len: Option<NodeId>,
    pub max_len: Option<NodeId>,
    pub pattern: Option<NodeId>,
    pub default: Option<NodeId>,
    pub deprecated: Option<String>,
}

impl fmt::Debug for SchemaFieldSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemaFieldSpec")
            .field("typ", &self.typ)
            .field("min", &self.min)
            .field("max", &self.max)
            .field("min_len", &self.min_len)
            .field("max_len", &self.max_len)
            .field("pattern", &self.pattern)
            .field("default", &self.default)
            .field(
                "deprecated",
                &self.deprecated.as_ref().map(|text| text.len()),
            )
            .finish()
    }
}

impl SchemaFieldSpec {
    pub fn bare(typ: TypeSpec) -> Self {
        Self {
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
}

/// A module node.
///
/// Every variant is a value of the Active IR after name resolution; `Ident`
/// is retained only because decoded third-party modules may still contain
/// one (the encoder never emits it for canonical modules produced from
/// `active-core`).
///
/// `Debug` is written by hand (never derived): blob payloads are summarized
/// by identity and secrets render as `Secret(***)`, so logging a module can
/// never dump payload or secret bytes.
///
/// `PartialEq` is written by hand too (never derived): it is `node_eq`,
/// the single equality implementation shared with
/// [`InfinityModule::structurally_eq`], so generic code comparing nodes and
/// module-level code can no longer disagree (INF-07). A derived impl would
/// call [`SecretBytes::eq`] — always false — and make a secret node unequal
/// to itself while the module holding it compares equal.
#[derive(Clone)]
pub enum Inode {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    DurationMs(u64),
    Quantity {
        value: NodeId,
        unit: super::UnitTag,
    },
    Array {
        elements: Vec<NodeId>,
    },
    Table {
        fields: Vec<(String, NodeId)>,
    },
    /// A structural secret literal. Equal to any other secret literal
    /// (presence only — the bytes are never compared, so this can never
    /// become a guessing oracle) and to nothing else.
    Secret(SecretBytes),
    /// A secret derived from a locator node (`secret.env(NAME)`,
    /// `secret(<expr>)`).
    SecretRef {
        locator: NodeId,
    },
    Ref(NodeId),
    Env {
        name: String,
        default: Option<NodeId>,
    },
    Ident(String),
    Interpolate {
        parts: Vec<InterpPart>,
    },
    Binary {
        op: BinOp,
        lhs: NodeId,
        rhs: NodeId,
    },
    Unary {
        op: UnOp,
        expr: NodeId,
    },
    Constrained {
        target: NodeId,
        constraint: Constraint,
    },
    Patch(PatchOp),
    SchemaField(SchemaFieldSpec),
    SchemaTable {
        fields: Vec<(String, NodeId)>,
        closed: bool,
    },
    SchemaArray {
        element: NodeId,
    },
    Semantic {
        tag: SemanticTag,
        inner: NodeId,
    },
    /// `blob(media_type, data)` construction site (reserved kind 24).
    ContentAddressed {
        media_type: NodeId,
        data: NodeId,
    },
    /// A materialised content-addressed blob identity.
    ///
    /// `payload` is present only for untainted blobs that were materialised;
    /// a tainted blob never carries bytes, and the codec refuses a tainted
    /// blob entry whose payload is non-empty.
    Blob {
        hash: [u8; 32],
        size: u64,
        tainted: bool,
        media_type: String,
        payload: Option<Vec<u8>>,
    },
}

impl PartialEq for Inode {
    /// Single node-equality implementation, shared with
    /// [`InfinityModule::structurally_eq`] via `node_eq`.
    ///
    /// Secret nodes compare by presence only (`Secret == Secret` is true
    /// regardless of content — the bytes are never read), float nodes
    /// compare by bits (so a NaN equals itself), and every other variant
    /// compares field by field. See `node_eq` for the rationale (INF-07).
    fn eq(&self, other: &Self) -> bool {
        node_eq(self, other)
    }
}

impl fmt::Debug for Inode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Inode::Null => f.write_str("Null"),
            Inode::Bool(value) => write!(f, "Bool({value})"),
            Inode::Int(value) => write!(f, "Int({value})"),
            Inode::Float(value) => write!(f, "Float({value})"),
            Inode::Str(value) => write!(f, "Str(<{} bytes>)", value.len()),
            Inode::DurationMs(ms) => write!(f, "DurationMs({ms})"),
            Inode::Quantity { value, .. } => write!(f, "Quantity({value}, <unit>)"),
            Inode::Array { elements } => write!(f, "Array({elements:?})"),
            Inode::Table { fields } => write!(f, "Table(<{} fields>)", fields.len()),
            Inode::Secret(_) => f.write_str("Secret(***)"),
            Inode::SecretRef { locator } => write!(f, "SecretRef({locator})"),
            Inode::Ref(id) => write!(f, "Ref({id})"),
            Inode::Env { name, default } => write!(f, "Env(<{} bytes>, {default:?})", name.len()),
            Inode::Ident(name) => write!(f, "Ident(<{} bytes>)", name.len()),
            Inode::Interpolate { parts } => write!(f, "Interpolate(<{} parts>)", parts.len()),
            Inode::Binary { op, lhs, rhs } => write!(f, "Binary({}, {lhs}, {rhs})", op.as_str()),
            Inode::Unary { op, expr } => write!(f, "Unary({}, {expr})", op.as_str()),
            Inode::Constrained { target, .. } => {
                write!(f, "Constrained({target}, <constraint>)")
            }
            Inode::Patch(_) => f.write_str("Patch(<op>)"),
            Inode::SchemaField(_) => f.write_str("SchemaField(<spec>)"),
            Inode::SchemaTable { fields, closed } => {
                write!(f, "SchemaTable(<{} fields>, closed={closed})", fields.len())
            }
            Inode::SchemaArray { element } => write!(f, "SchemaArray({element})"),
            Inode::Semantic { tag, inner } => write!(f, "Semantic({}, {inner})", tag.as_str()),
            Inode::ContentAddressed { data, .. } => {
                write!(f, "ContentAddressed(<media>, {data})")
            }
            Inode::Blob {
                hash: _,
                size,
                tainted,
                media_type,
                payload,
            } => write!(
                f,
                "Blob(blake3:<32 bytes>, size={size}, media=<{} bytes>, tainted={tainted}, payload={})",
                media_type.len(),
                match payload {
                    Some(bytes) => format!("{} bytes", bytes.len()),
                    None => "absent".to_string(),
                }
            ),
        }
    }
}

/// Lowercase hex of a 32-byte digest.
pub fn hash_hex(hash: &[u8; 32]) -> String {
    // Two pushes per byte into one pre-sized buffer. The previous version
    // formatted each byte with `format!`, which allocates 32 times per hash;
    // this is on the hot path of every content hash, receipt and log head.
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in hash {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Parse a 64-character hex digest.
pub fn parse_hash_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[index] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// Stable node-kind identity, usable without depending on wire ids.
///
/// Downstream tools (the RPC layer, projections, diagnostics) name kinds through
/// this enum; `code()` is the permanent wire discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum SerializedKind {
    Null,
    Bool,
    Int,
    Float,
    Str,
    DurationMs,
    Quantity,
    Array,
    Table,
    Secret,
    SecretRef,
    Ref,
    Env,
    Ident,
    Interpolate,
    Binary,
    Unary,
    Constrained,
    Patch,
    SchemaField,
    SchemaTable,
    SchemaArray,
    Semantic,
    Blob,
    ContentAddressed,
}

impl SerializedKind {
    pub const fn code(self) -> u8 {
        match self {
            SerializedKind::Null => 0,
            SerializedKind::Bool => 1,
            SerializedKind::Int => 2,
            SerializedKind::Float => 3,
            SerializedKind::Str => 4,
            SerializedKind::DurationMs => 5,
            SerializedKind::Quantity => 6,
            SerializedKind::Array => 7,
            SerializedKind::Table => 8,
            SerializedKind::Secret => 9,
            SerializedKind::SecretRef => 10,
            SerializedKind::Ref => 11,
            SerializedKind::Env => 12,
            SerializedKind::Ident => 13,
            SerializedKind::Interpolate => 14,
            SerializedKind::Binary => 15,
            SerializedKind::Unary => 16,
            SerializedKind::Constrained => 17,
            SerializedKind::Patch => 18,
            SerializedKind::SchemaField => 19,
            SerializedKind::SchemaTable => 20,
            SerializedKind::SchemaArray => 21,
            SerializedKind::Semantic => 22,
            SerializedKind::Blob => 23,
            SerializedKind::ContentAddressed => 24,
        }
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        let kind = match code {
            0 => SerializedKind::Null,
            1 => SerializedKind::Bool,
            2 => SerializedKind::Int,
            3 => SerializedKind::Float,
            4 => SerializedKind::Str,
            5 => SerializedKind::DurationMs,
            6 => SerializedKind::Quantity,
            7 => SerializedKind::Array,
            8 => SerializedKind::Table,
            9 => SerializedKind::Secret,
            10 => SerializedKind::SecretRef,
            11 => SerializedKind::Ref,
            12 => SerializedKind::Env,
            13 => SerializedKind::Ident,
            14 => SerializedKind::Interpolate,
            15 => SerializedKind::Binary,
            16 => SerializedKind::Unary,
            17 => SerializedKind::Constrained,
            18 => SerializedKind::Patch,
            19 => SerializedKind::SchemaField,
            20 => SerializedKind::SchemaTable,
            21 => SerializedKind::SchemaArray,
            22 => SerializedKind::Semantic,
            23 => SerializedKind::Blob,
            24 => SerializedKind::ContentAddressed,
            _ => return None,
        };
        Some(kind)
    }

    pub const fn name(self) -> &'static str {
        crate::view::node_kind_name(self.code())
    }
}

impl Inode {
    /// Stable kind identity of this node.
    pub const fn kind(&self) -> SerializedKind {
        match self {
            Inode::Null => SerializedKind::Null,
            Inode::Bool(_) => SerializedKind::Bool,
            Inode::Int(_) => SerializedKind::Int,
            Inode::Float(_) => SerializedKind::Float,
            Inode::Str(_) => SerializedKind::Str,
            Inode::DurationMs(_) => SerializedKind::DurationMs,
            Inode::Quantity { .. } => SerializedKind::Quantity,
            Inode::Array { .. } => SerializedKind::Array,
            Inode::Table { .. } => SerializedKind::Table,
            Inode::Secret(_) => SerializedKind::Secret,
            Inode::SecretRef { .. } => SerializedKind::SecretRef,
            Inode::Ref(_) => SerializedKind::Ref,
            Inode::Env { .. } => SerializedKind::Env,
            Inode::Ident(_) => SerializedKind::Ident,
            Inode::Interpolate { .. } => SerializedKind::Interpolate,
            Inode::Binary { .. } => SerializedKind::Binary,
            Inode::Unary { .. } => SerializedKind::Unary,
            Inode::Constrained { .. } => SerializedKind::Constrained,
            Inode::Patch(_) => SerializedKind::Patch,
            Inode::SchemaField(_) => SerializedKind::SchemaField,
            Inode::SchemaTable { .. } => SerializedKind::SchemaTable,
            Inode::SchemaArray { .. } => SerializedKind::SchemaArray,
            Inode::Semantic { .. } => SerializedKind::Semantic,
            Inode::Blob { .. } => SerializedKind::Blob,
            Inode::ContentAddressed { .. } => SerializedKind::ContentAddressed,
        }
    }
}

impl Inode {
    /// Stable kind discriminant (wire contract, `docs/spec/layout.md` §5.1).
    pub const fn kind_code(&self) -> u8 {
        match self {
            Inode::Null => 0,
            Inode::Bool(_) => 1,
            Inode::Int(_) => 2,
            Inode::Float(_) => 3,
            Inode::Str(_) => 4,
            Inode::DurationMs(_) => 5,
            Inode::Quantity { .. } => 6,
            Inode::Array { .. } => 7,
            Inode::Table { .. } => 8,
            Inode::Secret(_) => 9,
            Inode::SecretRef { .. } => 10,
            Inode::Ref(_) => 11,
            Inode::Env { .. } => 12,
            Inode::Ident(_) => 13,
            Inode::Interpolate { .. } => 14,
            Inode::Binary { .. } => 15,
            Inode::Unary { .. } => 16,
            Inode::Constrained { .. } => 17,
            Inode::Patch(_) => 18,
            Inode::SchemaField(_) => 19,
            Inode::SchemaTable { .. } => 20,
            Inode::SchemaArray { .. } => 21,
            Inode::Semantic { .. } => 22,
            Inode::Blob { .. } => 23,
            Inode::ContentAddressed { .. } => 24,
        }
    }

    /// Whether this node carries secret material or a secret locator.
    pub const fn is_secret(&self) -> bool {
        matches!(self, Inode::Secret(_) | Inode::SecretRef { .. })
    }

    /// Node references in canonical child order.
    ///
    /// This is the single source of truth for the dependency edges, the
    /// canonical numbering traversal, cycle detection and graph queries. It
    /// must list *every* node reference the variant holds.
    pub fn children(&self) -> Vec<NodeId> {
        match self {
            Inode::Quantity { value, .. } => vec![*value],
            Inode::Array { elements } => elements.clone(),
            Inode::Table { fields } => fields.iter().map(|(_, id)| *id).collect(),
            Inode::SecretRef { locator } => vec![*locator],
            Inode::Ref(id) => vec![*id],
            Inode::Env { default, .. } => default.iter().copied().collect(),
            Inode::Interpolate { parts } => parts
                .iter()
                .filter_map(|part| match part {
                    InterpPart::Expr(id) => Some(*id),
                    InterpPart::Literal(_) => None,
                })
                .collect(),
            Inode::Binary { lhs, rhs, .. } => vec![*lhs, *rhs],
            Inode::Unary { expr, .. } => vec![*expr],
            Inode::Constrained { target, .. } => vec![*target],
            Inode::Patch(op) => match op {
                PatchOp::Set { value, .. } => vec![*value],
                PatchOp::Remove { .. } | PatchOp::Rename { .. } => Vec::new(),
            },
            Inode::SchemaField(spec) => {
                let mut out = Vec::new();
                for id in [
                    spec.min,
                    spec.max,
                    spec.min_len,
                    spec.max_len,
                    spec.pattern,
                    spec.default,
                ]
                .into_iter()
                .flatten()
                {
                    out.push(id);
                }
                out
            }
            Inode::SchemaTable { fields, .. } => fields.iter().map(|(_, id)| *id).collect(),
            Inode::SchemaArray { element } => vec![*element],
            Inode::Semantic { inner, .. } => vec![*inner],
            Inode::ContentAddressed { media_type, data } => vec![*media_type, *data],
            Inode::Null
            | Inode::Bool(_)
            | Inode::Int(_)
            | Inode::Float(_)
            | Inode::Str(_)
            | Inode::DurationMs(_)
            | Inode::Secret(_)
            | Inode::Ident(_)
            | Inode::Blob { .. } => Vec::new(),
        }
    }

    /// Every string this node owns, for heap construction.
    pub fn strings(&self, out: &mut Vec<String>) {
        match self {
            Inode::Str(s) | Inode::Ident(s) => out.push(s.clone()),
            Inode::Table { fields } => {
                for (name, _) in fields {
                    out.push(name.clone());
                }
            }
            Inode::Env { name, .. } => out.push(name.clone()),
            Inode::Interpolate { parts } => {
                for part in parts {
                    if let InterpPart::Literal(s) = part {
                        out.push(s.clone());
                    }
                }
            }
            Inode::Constrained { constraint, .. } => match constraint {
                Constraint::Enum(items) => out.extend(items.iter().cloned()),
                Constraint::Pattern(s) | Constraint::Custom(s) => out.push(s.clone()),
                Constraint::MinMax { .. } | Constraint::Odd => {}
            },
            Inode::Patch(op) => match op {
                PatchOp::Set { path, .. } | PatchOp::Remove { path } => out.push(path.clone()),
                PatchOp::Rename { from, to } => {
                    out.push(from.clone());
                    out.push(to.clone());
                }
            },
            Inode::SchemaField(spec) => {
                if let TypeSpec::Enum(items) = &spec.typ {
                    out.extend(items.iter().cloned());
                }
                if let Some(deprecated) = &spec.deprecated {
                    out.push(deprecated.clone());
                }
            }
            Inode::SchemaTable { fields, .. } => {
                for (name, _) in fields {
                    out.push(name.clone());
                }
            }
            Inode::Blob { media_type, .. } => out.push(media_type.clone()),
            Inode::Null
            | Inode::Bool(_)
            | Inode::Int(_)
            | Inode::Float(_)
            | Inode::DurationMs(_)
            | Inode::Quantity { .. }
            | Inode::Array { .. }
            | Inode::Secret(_)
            | Inode::SecretRef { .. }
            | Inode::Ref(_)
            | Inode::Unary { .. }
            | Inode::Binary { .. }
            | Inode::SchemaArray { .. }
            | Inode::Semantic { .. }
            | Inode::ContentAddressed { .. } => {}
        }
    }
}

/// Annotation kinds (spec/annotations.md §2–§4).
#[derive(Clone, PartialEq)]
pub enum AnnotationKind {
    /// Documentation only, never enforced.
    Intent(String),
    /// A constraint predicate attached to a node.
    Constraint { source: String, expr: NodeId },
    /// Agent-immutable flag.
    AiImmutable(bool),
}

impl fmt::Debug for AnnotationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnnotationKind::Intent(text) => write!(f, "Intent(<{} bytes>)", text.len()),
            AnnotationKind::Constraint { expr, .. } => {
                write!(f, "Constraint {{ source: <redacted>, expr: {expr} }}")
            }
            AnnotationKind::AiImmutable(flag) => write!(f, "AiImmutable({flag})"),
        }
    }
}

/// One annotation attached to a node.
#[derive(Debug, Clone, PartialEq)]
pub struct Annotation {
    pub node: NodeId,
    pub kind: AnnotationKind,
}

/// Kinds of provenance entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProvKind {
    Text,
    Int,
    Flag,
    Hash,
    /// Input module content hash (delta/derivation lineage).
    Input,
}

impl ProvKind {
    pub const fn code(self) -> u32 {
        match self {
            ProvKind::Text => 0,
            ProvKind::Int => 1,
            ProvKind::Flag => 2,
            ProvKind::Hash => 3,
            ProvKind::Input => 4,
        }
    }

    /// Parse a provenance value kind.
    ///
    /// Code 4 (`Input`) is reserved: the wire validator refuses an entry with it,
    /// so the reader returns `None` rather than producing a value the encoder
    /// would have to refuse later.
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(ProvKind::Text),
            1 => Some(ProvKind::Int),
            2 => Some(ProvKind::Flag),
            3 => Some(ProvKind::Hash),
            _ => None,
        }
    }
}

/// A provenance value.
#[derive(Clone, PartialEq)]
pub enum ProvValue {
    Text(String),
    Int(i64),
    Flag(bool),
    Hash([u8; 32]),
}

impl fmt::Debug for ProvValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProvValue::Text(text) => write!(f, "Text(<{} bytes>)", text.len()),
            ProvValue::Int(value) => write!(f, "Int({value})"),
            ProvValue::Flag(flag) => write!(f, "Flag({flag})"),
            // A 32-byte secret can be used as a hash on a hand-built module, and
            // `Debug` runs before the encoder refuses it.
            ProvValue::Hash(_) => write!(f, "Hash(<32 bytes>)"),
        }
    }
}

/// One provenance entry: a typed key/value pair.
#[derive(Clone, PartialEq)]
pub struct ProvEntry {
    pub key: String,
    pub value: ProvValue,
}

impl fmt::Debug for ProvEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ProvEntry {{ key: <{} bytes>, value: {:?} }}",
            self.key.len(),
            self.value
        )
    }
}

impl ProvEntry {
    pub fn kind(&self) -> ProvKind {
        match self.value {
            ProvValue::Text(_) => ProvKind::Text,
            ProvValue::Int(_) => ProvKind::Int,
            ProvValue::Flag(_) => ProvKind::Flag,
            ProvValue::Hash(_) => ProvKind::Hash,
        }
    }
}

/// Module provenance: who produced this module, when, with what, from what.
#[derive(Clone, PartialEq, Default)]
pub struct Provenance {
    /// Producer identity (agent, tool, human, pipeline).
    pub producer: Option<String>,
    /// Unix epoch milliseconds; `0` means "unrecorded".
    pub timestamp_ms: u64,
    /// Model identity when an AI produced the module.
    pub model: Option<String>,
    /// Tool identity.
    pub tool: Option<String>,
    /// Content hash of the parent module this one derives from.
    pub parent: Option<[u8; 32]>,
    /// Free-form typed entries, sorted by key in canonical form.
    pub entries: Vec<ProvEntry>,
}

impl fmt::Debug for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provenance")
            .field("producer", &self.producer.as_ref().map(|text| text.len()))
            .field("timestamp_ms", &self.timestamp_ms)
            .field("model", &self.model.as_ref().map(|text| text.len()))
            .field("tool", &self.tool.as_ref().map(|text| text.len()))
            .field("parent", &self.parent.as_ref().map(|_| "<32 bytes>"))
            .field("entries", &self.entries)
            .finish()
    }
}

/// A canonical Active Infinity module.
///
/// The struct is an arena of [`Inode`] plus roots, bindings, annotations and
/// provenance. Edges are *derived* from node children, so a module can never
/// hold an edge table inconsistent with its nodes.
#[derive(Clone, Default)]
pub struct InfinityModule {
    nodes: Vec<Inode>,
    root: Option<NodeId>,
    bindings: Vec<(String, NodeId)>,
    annotations: Vec<Annotation>,
    provenance: Option<Provenance>,
    extensions: Vec<(u64, Vec<u8>)>,
}

/// Debug is an export path (I-3). Binding names, table keys, annotations,
/// provenance text and every other string field can contain a copy of a secret
/// literal, so the module is cloned and redacted before it is formatted.
/// Extension payloads print as a length: a payload can contain secret-shaped
/// bytes and has no safe renderer.
impl fmt::Debug for InfinityModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacting a large module clones the arena and scans every text field
        // against every secret. A debug print is not worth that cost, so a big
        // module prints a summary instead of its contents.
        if self.nodes.len() > 65_536 || self.decoded_payload_bytes() > (1 << 20) {
            return f
                .debug_struct("InfinityModule")
                .field("nodes", &self.nodes.len())
                .field("bindings", &self.bindings.len())
                .field("annotations", &self.annotations.len())
                .field("omitted", &"large module")
                .finish();
        }
        let secrets = crate::interop::secret_texts(self);
        let redact = |text: &str| crate::canonical::redact_text(text, &secrets);
        let mut redacted = self.clone();
        redact_for_debug(&mut redacted, &redact);
        let hash_secrets: std::collections::HashSet<[u8; 32]> = crate::interop::secret_bytes(self)
            .iter()
            .filter(|secret| secret.len() == 32)
            .map(|secret| {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(secret);
                hash
            })
            .collect();
        redact_hashes(&mut redacted, &hash_secrets);
        let extensions: Vec<(u64, usize)> = redacted
            .extensions
            .iter()
            .map(|(tag, payload)| (*tag, payload.len()))
            .collect();
        f.debug_struct("InfinityModule")
            .field("nodes", &redacted.nodes)
            .field("root", &redacted.root)
            .field("bindings", &redacted.bindings)
            .field("annotations", &redacted.annotations)
            .field("provenance", &redacted.provenance)
            .field("extensions", &extensions)
            .finish()
    }
}

/// Replace a 32-byte secret used as a hash with zeroes.
///
/// The encoder refuses such a module, but `Debug` runs before encode (logging,
/// panics) and on hand-built or bridged modules, where the hex would be the
/// secret itself.
fn redact_hashes(module: &mut InfinityModule, secrets: &std::collections::HashSet<[u8; 32]>) {
    if secrets.is_empty() {
        return;
    }
    for node in &mut module.nodes {
        if let Inode::Blob { hash, .. } = node {
            if secrets.contains(hash) {
                *hash = [0u8; 32];
            }
        }
    }
    if let Some(provenance) = &mut module.provenance {
        if let Some(parent) = &mut provenance.parent {
            if secrets.contains(parent) {
                *parent = [0u8; 32];
            }
        }
        for entry in &mut provenance.entries {
            if let ProvValue::Hash(hash) = &mut entry.value {
                if secrets.contains(hash) {
                    *hash = [0u8; 32];
                }
            }
        }
    }
}

fn redact_for_debug(module: &mut InfinityModule, redact: &impl Fn(&str) -> String) {
    for node in &mut module.nodes {
        redact_inode(node, redact);
    }
    for (name, _) in &mut module.bindings {
        *name = redact(name);
    }
    for annotation in &mut module.annotations {
        match &mut annotation.kind {
            AnnotationKind::Intent(text) => *text = redact(text),
            AnnotationKind::Constraint { source, .. } => *source = redact(source),
            AnnotationKind::AiImmutable(_) => {}
        }
    }
    if let Some(prov) = &mut module.provenance {
        if let Some(text) = &mut prov.producer {
            *text = redact(text);
        }
        if let Some(text) = &mut prov.model {
            *text = redact(text);
        }
        if let Some(text) = &mut prov.tool {
            *text = redact(text);
        }
        for entry in &mut prov.entries {
            entry.key = redact(&entry.key);
            if let ProvValue::Text(text) = &mut entry.value {
                *text = redact(text);
            }
        }
    }
}

fn redact_inode(node: &mut Inode, redact: &impl Fn(&str) -> String) {
    match node {
        Inode::Str(text) => *text = redact(text),
        Inode::Quantity { unit, .. } => {
            if let super::UnitTag::Named(name) = unit {
                *name = redact(name);
            }
        }
        Inode::Table { fields } | Inode::SchemaTable { fields, .. } => {
            for (name, _) in fields {
                *name = redact(name);
            }
        }
        Inode::Env { name, .. } => *name = redact(name),
        Inode::Ident(text) => *text = redact(text),
        Inode::Interpolate { parts } => {
            for part in parts {
                if let InterpPart::Literal(text) = part {
                    *text = redact(text);
                }
            }
        }
        Inode::Constrained { constraint, .. } => match constraint {
            Constraint::Enum(values) => {
                for value in values {
                    *value = redact(value);
                }
            }
            Constraint::Pattern(text) | Constraint::Custom(text) => *text = redact(text),
            Constraint::MinMax { .. } | Constraint::Odd => {}
        },
        Inode::Patch(op) => match op {
            PatchOp::Set { path, .. } | PatchOp::Remove { path } => *path = redact(path),
            PatchOp::Rename { from, to } => {
                *from = redact(from);
                *to = redact(to);
            }
        },
        Inode::SchemaField(spec) => {
            if let TypeSpec::Enum(values) = &mut spec.typ {
                for value in values {
                    *value = redact(value);
                }
            }
            if let Some(text) = &mut spec.deprecated {
                *text = redact(text);
            }
        }
        Inode::Blob { media_type, .. } => *media_type = redact(media_type),
        Inode::Null
        | Inode::Bool(_)
        | Inode::Int(_)
        | Inode::Float(_)
        | Inode::DurationMs(_)
        | Inode::Array { .. }
        | Inode::Secret(_)
        | Inode::SecretRef { .. }
        | Inode::Ref(_)
        | Inode::Binary { .. }
        | Inode::Unary { .. }
        | Inode::SchemaArray { .. }
        | Inode::Semantic { .. }
        | Inode::ContentAddressed { .. } => {}
    }
}

impl PartialEq for InfinityModule {
    /// Canonical structural equality: two modules are equal when their
    /// canonical forms match, so arena order, table field order and blob
    /// numbering are irrelevant.
    ///
    /// Secret *contents* are never compared — only the fact that a secret is
    /// there — so equality can never become a guessing oracle, and a module
    /// holding a secret is equal to a structurally identical copy of itself.
    /// Use [`SecretBytes`] directly when you need the anti-oracle behaviour of
    /// two secret values.
    ///
    /// When either module cannot be prepared (dangling reference, duplicate
    /// binding, cycle, over a limit, …), [`InfinityModule::structurally_eq`]
    /// falls back to a raw-arena comparison so `==` stays reflexive; use
    /// [`InfinityModule::try_structurally_eq`] when you need to distinguish
    /// "different" from "unpreparable" (INF-07). The comparison always uses
    /// the default ceilings; for a caller ceiling use
    /// [`InfinityModule::structurally_eq_with_limits`].
    fn eq(&self, other: &Self) -> bool {
        self.structurally_eq(other)
    }
}

/// Compare two canonical nodes, blinding secret payloads.
///
/// This is the single node-equality implementation: [`Inode`]'s `PartialEq`
/// delegates here, and [`InfinityModule::structurally_eq`] compares its
/// prepared nodes with it, so the two levels can no longer disagree
/// (INF-07). The match is exhaustive on purpose — a derived `PartialEq`
/// would call [`SecretBytes::eq`] (always false) for the `Secret` variant
/// and `f64::eq` (NaN unequal to itself) for `Float`, which is exactly the
/// divergence this function exists to prevent. A new `Inode` variant fails
/// to compile here until its comparison is decided explicitly.
///
/// Security: the `Secret` arm never reads the bytes — two secret nodes are
/// equal by presence only. The result is independent of the secret contents,
/// so no sequence of comparisons can confirm a guess, and the comparison
/// itself is O(1): there is no content-dependent timing to measure. (A
/// constant-time byte comparison would be the wrong tool here: it would
/// still answer "equal or not" about the contents, which is the oracle.
/// Presence-only answers a different question — "are both nodes secrets?" —
/// whose answer the node kind already makes public via [`Inode::kind`].)
fn node_eq(left: &Inode, right: &Inode) -> bool {
    // Matched on `left` with no wildcard arm: adding an `Inode` variant
    // fails to compile here until its comparison is decided explicitly, so
    // the INF-07 bug class (a variant silently unequal to itself) cannot
    // recur. Each arm's inner `_ => false` covers only cross-variant pairs.
    match left {
        // Presence only: never reads the bytes, never a timing oracle.
        Inode::Secret(_) => matches!(right, Inode::Secret(_)),
        // Canonicalization normalizes floats; compare their bits so a NaN is
        // equal to itself.
        Inode::Float(a) => match right {
            Inode::Float(b) => a.to_bits() == b.to_bits(),
            _ => false,
        },
        Inode::Null => matches!(right, Inode::Null),
        Inode::Bool(a) => match right {
            Inode::Bool(b) => a == b,
            _ => false,
        },
        Inode::Int(a) => match right {
            Inode::Int(b) => a == b,
            _ => false,
        },
        Inode::Str(a) => match right {
            Inode::Str(b) => a == b,
            _ => false,
        },
        Inode::DurationMs(a) => match right {
            Inode::DurationMs(b) => a == b,
            _ => false,
        },
        Inode::Quantity { value, unit } => match right {
            Inode::Quantity {
                value: other_value,
                unit: other_unit,
            } => value == other_value && unit == other_unit,
            _ => false,
        },
        Inode::Array { elements } => match right {
            Inode::Array { elements: other } => elements == other,
            _ => false,
        },
        Inode::Table { fields } => match right {
            Inode::Table { fields: other } => fields == other,
            _ => false,
        },
        Inode::SecretRef { locator } => match right {
            Inode::SecretRef { locator: other } => locator == other,
            _ => false,
        },
        Inode::Ref(id) => match right {
            Inode::Ref(other) => id == other,
            _ => false,
        },
        Inode::Env { name, default } => match right {
            Inode::Env {
                name: other_name,
                default: other_default,
            } => name == other_name && default == other_default,
            _ => false,
        },
        Inode::Ident(name) => match right {
            Inode::Ident(other) => name == other,
            _ => false,
        },
        Inode::Interpolate { parts } => match right {
            Inode::Interpolate { parts: other } => parts == other,
            _ => false,
        },
        Inode::Binary { op, lhs, rhs } => match right {
            Inode::Binary {
                op: other_op,
                lhs: other_lhs,
                rhs: other_rhs,
            } => op == other_op && lhs == other_lhs && rhs == other_rhs,
            _ => false,
        },
        Inode::Unary { op, expr } => match right {
            Inode::Unary {
                op: other_op,
                expr: other_expr,
            } => op == other_op && expr == other_expr,
            _ => false,
        },
        Inode::Constrained { target, constraint } => match right {
            Inode::Constrained {
                target: other_target,
                constraint: other_constraint,
            } => target == other_target && constraint == other_constraint,
            _ => false,
        },
        Inode::Patch(op) => match right {
            Inode::Patch(other) => op == other,
            _ => false,
        },
        Inode::SchemaField(spec) => match right {
            Inode::SchemaField(other) => spec == other,
            _ => false,
        },
        Inode::SchemaTable { fields, closed } => match right {
            Inode::SchemaTable {
                fields: other_fields,
                closed: other_closed,
            } => fields == other_fields && closed == other_closed,
            _ => false,
        },
        Inode::SchemaArray { element } => match right {
            Inode::SchemaArray { element: other } => element == other,
            _ => false,
        },
        Inode::Semantic { tag, inner } => match right {
            Inode::Semantic {
                tag: other_tag,
                inner: other_inner,
            } => tag == other_tag && inner == other_inner,
            _ => false,
        },
        Inode::ContentAddressed { media_type, data } => match right {
            Inode::ContentAddressed {
                media_type: other_media,
                data: other_data,
            } => media_type == other_media && data == other_data,
            _ => false,
        },
        Inode::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => match right {
            Inode::Blob {
                hash: other_hash,
                size: other_size,
                tainted: other_tainted,
                media_type: other_media,
                payload: other_payload,
            } => {
                hash == other_hash
                    && size == other_size
                    && tainted == other_tainted
                    && media_type == other_media
                    && payload == other_payload
            }
            _ => false,
        },
    }
}

impl InfinityModule {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a node, returning its id.
    ///
    /// # Panics
    ///
    /// Panics when the arena already holds `u32::MAX` nodes, because a node id
    /// is a `u32`. Use [`InfinityModule::try_push`] in code that accepts a
    /// caller-controlled loop count.
    pub fn push(&mut self, node: Inode) -> NodeId {
        match self.try_push(node) {
            Ok(id) => id,
            Err(error) => panic!("{error}"),
        }
    }

    /// Add a node, or report the arena is full.
    pub fn try_push(&mut self, node: Inode) -> Result<NodeId, super::Error> {
        if self.nodes.len() >= u32::MAX as usize {
            return Err(super::Error::Limit {
                kind: "nodes",
                limit: u32::MAX as u64,
            });
        }
        let id = NodeId(self.nodes.len() as u32);
        self.nodes.push(node);
        Ok(id)
    }

    /// Alias for [`InfinityModule::push`], mirroring `Module::add_node`.
    pub fn add_node(&mut self, node: Inode) -> NodeId {
        self.push(node)
    }

    pub fn get(&self, id: NodeId) -> Option<&Inode> {
        self.nodes.get(id.index())
    }

    pub fn get_mut(&mut self, id: NodeId) -> Option<&mut Inode> {
        self.nodes.get_mut(id.index())
    }

    pub fn node_mut(&mut self, id: NodeId) -> Result<&mut Inode, super::Error> {
        self.nodes
            .get_mut(id.index())
            .ok_or(super::Error::NodeRef(id.0))
    }

    pub fn nodes(&self) -> &[Inode] {
        &self.nodes
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn root(&self) -> Option<NodeId> {
        self.root
    }

    pub fn set_root(&mut self, root: Option<NodeId>) {
        self.root = root;
    }

    pub fn bindings(&self) -> &[(String, NodeId)] {
        &self.bindings
    }

    /// Drop every name binding.
    pub fn clear_bindings(&mut self) {
        self.bindings.clear();
    }

    /// Bind a name to a node. Replaces an existing binding with the same name.
    pub fn bind(&mut self, name: impl Into<String>, id: NodeId) {
        let name = name.into();
        if let Some(slot) = self.bindings.iter_mut().find(|(n, _)| *n == name) {
            slot.1 = id;
        } else {
            self.bindings.push((name, id));
        }
    }

    pub fn annotations(&self) -> &[Annotation] {
        &self.annotations
    }

    pub fn annotate(&mut self, node: NodeId, kind: AnnotationKind) {
        self.annotations.push(Annotation { node, kind });
    }

    /// Repoint every annotation subject and constraint expression equal to
    /// `from` at `to`, dropping exact duplicates the repoint creates.
    ///
    /// Stream `PutNode` carries a fragment root's annotations on the
    /// imported root copy, then moves the root's content into the target:
    /// without the repoint the annotation would point at the copy, which
    /// the following [`Self::prune_unreachable`] drops (INF-14). The
    /// repoint can land an annotation on top of an identical one the base
    /// already held (a repeated identical delta); canonical `prepare`
    /// dedupes exact annotations, so dropping the duplicate here is
    /// canonical-form-preserving and keeps the annotation list bounded.
    pub(crate) fn repoint_annotations(&mut self, from: NodeId, to: NodeId) {
        if from == to {
            return;
        }
        let mut touched: Vec<usize> = Vec::new();
        for (index, annotation) in self.annotations.iter_mut().enumerate() {
            let mut moved = false;
            if annotation.node == from {
                annotation.node = to;
                moved = true;
            }
            if let AnnotationKind::Constraint { expr, .. } = &mut annotation.kind {
                if *expr == from {
                    *expr = to;
                    moved = true;
                }
            }
            if moved {
                touched.push(index);
            }
        }
        // Only a repointed annotation can have become a duplicate: the
        // others were already distinct, so this stays linear in the
        // repointed few instead of quadratic in the whole list.
        for index in touched.into_iter().rev() {
            let candidate = &self.annotations[index];
            let duplicate = self.annotations.iter().enumerate().any(|(other, held)| {
                other != index && held.node == candidate.node && held.kind == candidate.kind
            });
            if duplicate {
                self.annotations.remove(index);
            }
        }
    }

    /// Drop every annotation.
    pub fn clear_annotations(&mut self) {
        self.annotations.clear();
    }

    /// Remove a binding by name; returns the old target when present.
    pub fn remove_binding(&mut self, name: &str) -> Option<NodeId> {
        let position = self.bindings.iter().position(|(key, _)| key == name)?;
        Some(self.bindings.remove(position).1)
    }

    pub fn provenance(&self) -> Option<&Provenance> {
        self.provenance.as_ref()
    }

    /// True when the module holds any secret node: a literal or a locator
    /// (`SecretRef`). A gate that only looked for the literal missed
    /// `secret(env.TOKEN)` modules.
    pub fn has_secret(&self) -> bool {
        self.nodes.iter().any(Inode::is_secret)
    }

    /// Canonical structural equality, blinding secret payloads.
    ///
    /// This is what [`PartialEq`] implements; it is also available by name for
    /// readers who want the intent spelled out.
    ///
    /// Equality is over the canonical (reachable) form, plus the raw node
    /// count: two modules with different numbers of nodes are never equal,
    /// so an extra unreachable node is a difference (INF-04). The *content*
    /// of unreachable nodes is still not compared — no canonical numbering
    /// exists for a node no root reaches, so there is nothing order-free to
    /// compare them by. Two modules with the same reachable form and the
    /// same node count but different unreachable content compare equal; if
    /// that matters, call [`Self::check_reachable`] first and compare the
    /// raw arenas. `encode()` refuses an unreachable node by default, so an
    /// unreachable node can only exist in a module that was never encoded.
    ///
    /// When either module cannot be prepared (dangling reference, duplicate
    /// binding, cycle, over a limit, …) this falls back to a raw-arena
    /// comparison (`raw_eq`) instead of returning false: `==` stays
    /// reflexive — a module is always equal to itself and to its clone —
    /// and two unpreparable modules compare by their actual content. The
    /// fallback never treats "invalid" as "different". Use
    /// [`Self::try_structurally_eq`] when you need to distinguish
    /// "different" from "unpreparable" (INF-07). This always prepares at the
    /// default ceilings; for a caller ceiling use
    /// [`Self::structurally_eq_with_limits`].
    pub fn structurally_eq(&self, other: &Self) -> bool {
        match self.try_structurally_eq(other) {
            Ok(equal) => equal,
            Err(_) => self.raw_eq(other),
        }
    }

    /// Canonical structural equality, or the reason it cannot be decided.
    ///
    /// Returns `Ok(true)` / `Ok(false)` when both modules prepare, and
    /// `Err` when `prepare()` fails on either side — the caller then knows
    /// the modules are unpreparable rather than merely different. This is
    /// the tri-state form of [`Self::structurally_eq`]: `==` answers with
    /// the raw-arena fallback where this answers with the error (INF-07).
    pub fn try_structurally_eq(&self, other: &Self) -> Result<bool, super::Error> {
        let left = crate::canonical::prepare(self)?;
        let right = crate::canonical::prepare(other)?;
        Ok(Self::prepared_eq(
            self.nodes.len(),
            &left,
            other.nodes.len(),
            &right,
        ))
    }

    /// Canonical structural equality under the caller's `limits`.
    ///
    /// The with-limits form of [`Self::structurally_eq`]: both modules are
    /// prepared with `prepare_with_limits` instead of the default ceilings,
    /// so a module past the default depth (or any other default ceiling)
    /// can still be compared canonically against its own round-trip -- the
    /// raised-ceiling counterpart of [`crate::encode_with_limits`] and
    /// [`crate::decode_with`]. When either module cannot be prepared at the
    /// caller limits this falls back to the raw-arena comparison (`raw_eq`),
    /// exactly like [`Self::structurally_eq`] (INF-07) -- including a zero
    /// ceiling, which is an argument error and therefore a prepare failure
    /// here. Use [`Self::try_structurally_eq_with_limits`] when you need to
    /// distinguish "different" from "unpreparable"; it surfaces the error
    /// instead.
    pub fn structurally_eq_with_limits(&self, other: &Self, limits: crate::layout::Limits) -> bool {
        match self.try_structurally_eq_with_limits(other, limits) {
            Ok(equal) => equal,
            Err(_) => self.raw_eq(other),
        }
    }

    /// Canonical structural equality under the caller's `limits`, or the
    /// reason it cannot be decided.
    ///
    /// Returns `Ok(true)` / `Ok(false)` when both modules prepare at the
    /// caller limits, and `Err` when `prepare_with_limits` fails on either
    /// side -- the caller then knows the modules are unpreparable at those
    /// limits rather than merely different. This is the tri-state form of
    /// [`Self::structurally_eq_with_limits`]: the bool form answers with
    /// the raw-arena fallback where this answers with the error (INF-07).
    /// A zero ceiling is an argument error (`Error::InvalidArgument`).
    pub fn try_structurally_eq_with_limits(
        &self,
        other: &Self,
        limits: crate::layout::Limits,
    ) -> Result<bool, super::Error> {
        let left = crate::canonical::prepare_with_limits(self, limits)?;
        let right = crate::canonical::prepare_with_limits(other, limits)?;
        Ok(Self::prepared_eq(
            self.nodes.len(),
            &left,
            other.nodes.len(),
            &right,
        ))
    }

    /// Canonical-form comparison of two prepared modules.
    ///
    /// The `*_node_count` arguments are the *raw* arena sizes, not the
    /// prepared sizes: prepare() drops unreachable nodes, so without this
    /// an extra unreachable node would be invisible to the comparison
    /// (INF-04).
    fn prepared_eq(
        left_node_count: usize,
        left: &crate::canonical::Prepared,
        right_node_count: usize,
        right: &crate::canonical::Prepared,
    ) -> bool {
        left_node_count == right_node_count
            && left.root == right.root
            && left.extensions == right.extensions
            && left.bindings == right.bindings
            && left.annotations == right.annotations
            && left.provenance == right.provenance
            && left.strings == right.strings
            && left.units == right.units
            && left.blobs == right.blobs
            && left.hashes == right.hashes
            && left.numbers == right.numbers
            && left.secret_count() == right.secret_count()
            && left.types.len() == right.types.len()
            && left
                .types
                .iter()
                .zip(right.types.iter())
                .all(|(a, b)| a.spec == b.spec && a.aux == b.aux)
            && left.nodes.len() == right.nodes.len()
            && left
                .nodes
                .iter()
                .zip(right.nodes.iter())
                .all(|(a, b)| node_eq(a, b))
    }

    /// Raw-arena comparison, used only when `prepare()` fails on either side.
    ///
    /// Compares every field of the module as stored — roots, bindings,
    /// annotations, provenance, extensions, node count and every node via
    /// [`node_eq`] — so two unpreparable modules compare by their actual
    /// content instead of both collapsing to "not equal". In particular a
    /// module with a dangling reference is equal to its own clone. This is
    /// deliberately *not* canonical: arena order matters here, because no
    /// canonical numbering exists for a module that cannot be prepared
    /// (INF-07). Callers that need canonical equality for valid modules
    /// must use [`Self::try_structurally_eq`] and handle the error.
    fn raw_eq(&self, other: &Self) -> bool {
        self.nodes.len() == other.nodes.len()
            && self.root == other.root
            && self.bindings == other.bindings
            && self.annotations == other.annotations
            && self.provenance == other.provenance
            && self.extensions == other.extensions
            && self
                .nodes
                .iter()
                .zip(other.nodes.iter())
                .all(|(a, b)| node_eq(a, b))
    }

    /// Append an extension block (tag, payload).
    ///
    /// Tags are unique; the canonical encoder sorts blocks by tag and refuses a
    /// duplicate. Extension payloads are opaque bytes owned by the application;
    /// the codec never interprets them.
    pub fn add_extension(&mut self, tag: u64, payload: impl Into<Vec<u8>>) {
        self.extensions.push((tag, payload.into()));
    }

    /// Extension blocks, in stored order.
    pub fn extensions(&self) -> &[(u64, Vec<u8>)] {
        &self.extensions
    }

    /// Replace the extension set.
    pub fn set_extensions(&mut self, extensions: Vec<(u64, Vec<u8>)>) {
        self.extensions = extensions;
    }

    pub fn set_provenance(&mut self, provenance: Option<Provenance>) {
        // Provenance is a map keyed by name: the last value for a key wins, so
        // the stored form can never contain the duplicate keys that validation
        // (correctly) rejects. Entries stay sorted for canonical equality.
        self.provenance = provenance.map(|prov| {
            let mut by_key: std::collections::BTreeMap<String, ProvValue> =
                std::collections::BTreeMap::new();
            for entry in prov.entries {
                by_key.insert(entry.key, entry.value);
            }
            let entries: Vec<ProvEntry> = by_key
                .into_iter()
                .map(|(key, value)| ProvEntry { key, value })
                .collect();
            Provenance { entries, ..prov }
        });
    }

    /// Roots used to define the reachable graph: the module root, every
    /// binding, every annotation subject, and provenance-only references.
    pub fn roots(&self) -> Vec<NodeId> {
        let mut roots = Vec::new();
        if let Some(root) = self.root {
            roots.push(root);
        }
        let mut bindings: Vec<&(String, NodeId)> = self.bindings.iter().collect();
        bindings.sort_by(|a, b| a.0.cmp(&b.0));
        roots.extend(bindings.into_iter().map(|(_, id)| *id));
        for annotation in &self.annotations {
            roots.push(annotation.node);
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                roots.push(*expr);
            }
        }
        roots
    }

    /// Structural dependency edges, direction dependency -> dependent, sorted
    /// and deduplicated: exactly the wire edge table.
    ///
    /// One edge per node reference (`Inode::children()`), so this is the
    /// same set `encode` writes (`encode::derive_edges`) and the validator
    /// demands (`validate::check_edges`): a downstream consumer (RPC graph
    /// queries, store indexing, merge) that reads `edges()` sees the graph
    /// the wire sees -- same edges, same counts, same acyclicity.
    ///
    /// A Constraint annotation's expression is NOT a structural edge: the
    /// wire edge table is derived from node references only, and an
    /// annotation edge does not participate in the acyclicity of the
    /// structural graph. It DOES participate in `validate_structure`'s
    /// acyclicity and depth sweeps, which run over the combined graph
    /// (CAND-R2-INF-DEC02-OPT-C) -- `edges()` not containing the edge is
    /// not a licence to hold a cyclic annotation graph. The full
    /// dependency set, annotation-expression edges included, is
    /// [`Self::edges_including_annotations`].
    pub fn edges(&self) -> Vec<(NodeId, NodeId)> {
        let mut edges = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            let dependent = NodeId(index as u32);
            for child in node.children() {
                edges.push((child, dependent));
            }
        }
        edges.sort_unstable();
        edges.dedup();
        edges
    }
    /// Dependency edges including annotation-expression edges, direction
    /// dependency -> dependent, sorted and deduplicated.
    ///
    /// The structural edges of [`Self::edges`] plus one edge
    /// `(expr, subject)` per Constraint annotation: a constraint annotation
    /// on a subject depends on its expression, and a graph query that
    /// omitted it would report an incomplete dependency set. These extra
    /// edges are not structural -- the wire edge table omits them, so a
    /// consumer that needs the graph the wire sees must use [`Self::edges`].
    /// They DO participate in `validate_structure`'s acyclicity and depth
    /// sweeps (CAND-R2-INF-DEC02-OPT-C), which run over this combined set.
    pub fn edges_including_annotations(&self) -> Vec<(NodeId, NodeId)> {
        let mut edges = Vec::new();
        for (index, node) in self.nodes.iter().enumerate() {
            let dependent = NodeId(index as u32);
            for child in node.children() {
                edges.push((child, dependent));
            }
        }
        for annotation in &self.annotations {
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                edges.push((*expr, annotation.node));
            }
        }
        edges.sort_unstable();
        edges.dedup();
        edges
    }

    /// Reverse adjacency (dependent -> dependencies), over the structural
    /// edges of [`Self::edges`]: node references only, no
    /// annotation-expression edges. The full set is
    /// [`Self::dependency_map_including_annotations`].
    pub fn dependency_map(&self) -> HashMap<NodeId, Vec<NodeId>> {
        let mut map: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
        for (index, node) in self.nodes.iter().enumerate() {
            map.insert(NodeId(index as u32), node.children());
        }
        map
    }
    /// Reverse adjacency (dependent -> dependencies), including the
    /// expression a Constraint annotation depends on; see
    /// [`Self::edges_including_annotations`].
    pub fn dependency_map_including_annotations(&self) -> HashMap<NodeId, Vec<NodeId>> {
        let mut map: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
        for (index, node) in self.nodes.iter().enumerate() {
            map.insert(NodeId(index as u32), node.children());
        }
        for annotation in &self.annotations {
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                map.entry(annotation.node).or_default().push(*expr);
            }
        }
        map
    }

    /// Check the structural invariants of the node graph, **except
    /// reachability** and the cross-table coherence rules.
    ///
    /// References, table-field uniqueness, canonical numbers, constraint
    /// coherence, bindings and acyclicity are checked here. Reachability is not,
    /// for two reasons that are both part of the contract:
    ///
    /// - canonicalization renumbers from the roots and drops an unreachable node
    ///   (`canonical.rs`), which is what lets `stream::apply_delta_in_place`
    ///   replace a subtree without compacting the arena on every patch;
    /// - a received image is checked by the wire validator
    ///   (`validate::Validated`), which *does* refuse an unreachable node.
    ///
    /// Callers that hand-build a module and want the wire rule can call
    /// [`Self::check_reachable`] explicitly — and `encode()` calls it by
    /// default (INF-04), so a module with an unreachable node is refused at
    /// the encode boundary unless the caller opts in with
    /// `EncodeOpts::drop_unreachable`. This function stays a structural
    /// well-formedness check: the encoder needs it before it normalizes,
    /// and reachability is enforced separately at the encode boundary.
    ///
    /// Unit-table completeness, type-spec shape (an empty enum, a missing type),
    /// blob payload/size/hash agreement and extension uniqueness are enforced by
    /// the encoder (`prepare`) and by the wire validator, not here: this function
    /// answers "is the node graph well formed", which is what the encoder needs
    /// before it normalizes.
    ///
    /// `max_nodes` and `max_depth` bound the work so a hostile module cannot
    /// make this function hang or recurse without limit. `max_depth` is a
    /// hard ceiling: `0` is rejected with `Error::InvalidArgument`, not
    /// read as "unlimited" (INF-09) — the same value `Limits::check`
    /// rejects, so the two can never disagree about what `0` means.
    ///
    /// Acyclicity and depth run over the COMBINED graph -- node children
    /// plus one subject -> expression (the reverse of the public
    /// dependency edge; longest path is unchanged) edge per Constraint
    /// annotation, exactly as `validate::Validated` checks the wire image
    /// (CAND-R2-INF-DEC02-OPT-C): a hand-built module with an annotation
    /// cycle is refused with `Error::Cycle`, and an annotation chain
    /// counts against `max_depth` exactly as a content chain does. On
    /// top of the caller's ceiling, the absolute 128 annotation-edge
    /// ceiling is enforced here too, by a third sweep
    /// (`check_annotation_depth`, CAND-R2-INF-DEC02-OPT-C-R1-S8,
    /// mirroring `Validated::check_annotation_depth`): a >128-edge
    /// annotation chain is refused with `Error::Limit { kind:
    /// "annotation depth", limit: 128 }` regardless of `max_depth` --
    /// the same refusal the encode boundary (`prepare` /
    /// `check_annotation_graph`) and the decode boundary (`Validated`)
    /// already give. Content depth, by contrast, still follows only
    /// the caller's ceiling: a 200-deep content chain passes at 4096
    /// while a 200-edge annotation chain is refused there. That
    /// annotation/content asymmetry is deliberate -- the 128 cap is a
    /// property of annotation signatures, not of the caller's budget --
    /// and is pinned by `tests/r2_inf_dec02_opt_c_r1_s8_tests.rs`.
    pub fn validate_structure(&self, max_nodes: u64, max_depth: u32) -> Result<(), super::Error> {
        use super::Error;
        if max_depth == 0 {
            return Err(Error::InvalidArgument("max_depth must be non-zero"));
        }
        if self.nodes.len() as u64 > max_nodes {
            return Err(Error::Limit {
                kind: "nodes",
                limit: max_nodes,
            });
        }
        let count = self.nodes.len() as u32;
        let check = |id: NodeId| -> Result<(), Error> {
            if id.0 >= count {
                return Err(Error::NodeRef(id.0));
            }
            Ok(())
        };
        // A single node can declare an unbounded vector (array elements, table
        // fields, interpolation parts, enum members). `children()` would clone
        // it and the encoder would walk it once per pass, so bound the width
        // before any of that work.
        const MAX_NODE_WIDTH: usize = 1 << 24;
        for node in &self.nodes {
            let width = match node {
                Inode::Array { elements } => elements.len(),
                Inode::Table { fields } | Inode::SchemaTable { fields, .. } => fields.len(),
                Inode::Interpolate { parts } => parts.len(),
                Inode::Constrained {
                    constraint: Constraint::Enum(items),
                    ..
                } => items.len(),
                Inode::SchemaField(spec) => match &spec.typ {
                    TypeSpec::Enum(members) => members.len(),
                    _ => 0,
                },
                _ => 0,
            };
            if width > MAX_NODE_WIDTH {
                return Err(Error::Limit {
                    kind: "node width",
                    limit: MAX_NODE_WIDTH as u64,
                });
            }
            if let Inode::Quantity {
                unit: UnitTag::Named(name),
                ..
            } = node
            {
                if name.is_empty() {
                    // The wire rejects an empty named unit, so the encoder must
                    // not produce an image it cannot read back.
                    return Err(Error::Encode("named unit has an empty name"));
                }
                if UnitTag::is_builtin_name(name) {
                    // The wire rejects a named unit that spells a built-in
                    // (INF-UNIT-03 §4.7), so the encoder must not produce an
                    // image it cannot read back.
                    return Err(Error::Encode("named unit spells a built-in unit name"));
                }
            }
        }
        for (index, node) in self.nodes.iter().enumerate() {
            let id = NodeId(index as u32);
            for child in node.children() {
                check(child)?;
            }
            match node {
                Inode::Table { fields } | Inode::SchemaTable { fields, .. } => {
                    // O(k) duplicate detection: a 256-field table is common and
                    // the quadratic form dominated encoding time.
                    let mut seen = std::collections::HashSet::with_capacity(fields.len());
                    for (name, _) in fields {
                        if !seen.insert(name.as_str()) {
                            return Err(Error::DuplicateField { node: id.0 });
                        }
                    }
                }
                // A NaN's bit pattern is not checked here: canonicalization maps
                // every NaN to the one permitted quiet NaN (`layout::canonical_f64`),
                // so an in-memory module may carry any NaN and still encode. The
                // wire validator refuses an image whose NaN is not canonical.
                Inode::Float(_) => {}
                Inode::Constrained { constraint, .. } => match constraint {
                    Constraint::MinMax {
                        min: Some(min),
                        max: Some(max),
                    } if min > max => {
                        return Err(Error::Node {
                            id: id.0,
                            reason: "constraint min exceeds max",
                        });
                    }
                    Constraint::Enum(items) if items.is_empty() => {
                        return Err(Error::Node {
                            id: id.0,
                            reason: "empty enum constraint",
                        });
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        if let Some(root) = self.root {
            check(root)?;
        }
        let mut seen = std::collections::HashSet::new();
        for (name, id) in &self.bindings {
            check(*id)?;
            if !seen.insert(name.as_str()) {
                return Err(Error::DuplicateBinding);
            }
        }
        for annotation in &self.annotations {
            check(annotation.node)?;
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                check(*expr)?;
            }
        }
        self.check_acyclic(count)?;
        self.check_depth(max_depth)?;
        // CAND-R2-INF-DEC02-OPT-C-R1-S8: the absolute 128
        // annotation-edge ceiling, as a third IR sweep mirroring
        // `validate::Validated::check_annotation_depth`. It runs last
        // so existing error precedence is preserved: a cycle still
        // reports `Error::Cycle` and a combined depth past the
        // caller's ceiling still reports `Error::Depth`; the absolute
        // ceiling is observable only when the caller's ceiling
        // exceeds the combined depth. See the asymmetry note on
        // `check_annotation_depth`: annotation depth is absolute
        // while content depth follows the caller's ceiling.
        self.check_annotation_depth()?;
        Ok(())
    }

    /// Every node must be reachable from a root (module root, binding,
    /// annotation subject or constraint expression).
    ///
    /// The wire validator refuses an unreachable node, and `encode()` refuses
    /// one too (INF-04) unless the caller opts in with
    /// `EncodeOpts::drop_unreachable`, because canonicalization drops it: a
    /// module that passes every other check but hides a node would otherwise
    /// encode to a *different* module — an orphan secret would vanish from the
    /// image while `structurally_eq` reported the two as equal. This check is
    /// linear and iterative.
    pub fn check_reachable(&self) -> Result<(), super::Error> {
        use super::Error;
        let count = self.nodes.len();
        if count == 0 {
            return Ok(());
        }
        let mut seen = vec![false; count];
        let mut stack: Vec<NodeId> = self
            .roots()
            .into_iter()
            .filter(|id| !id.is_none() && id.index() < count)
            .collect();
        while let Some(id) = stack.pop() {
            if seen[id.index()] {
                continue;
            }
            seen[id.index()] = true;
            for child in self.nodes[id.index()].children() {
                if child.index() < count && !seen[child.index()] {
                    stack.push(child);
                }
            }
        }
        if let Some(index) = seen.iter().position(|reached| !reached) {
            return Err(Error::Node {
                id: index as u32,
                reason: "unreachable node",
            });
        }
        Ok(())
    }

    /// Drop every node unreachable from the module roots, renumbering the
    /// survivors in place (compacted, arena order preserved).
    ///
    /// Reachability is exactly [`Self::check_reachable`]'s: the module
    /// root, binding targets, annotation subjects and constraint
    /// expressions, then node children. Annotations whose subject or
    /// constraint expression was pruned go with their node: keeping one
    /// would leave a dangling annotation `validate_structure` refuses.
    /// A binding or root that dangles (possible only in a hand-built
    /// module, never in a decoded one) is dropped the same way instead
    /// of failing the prune.
    ///
    /// Annotations are roots, so a node an annotation still points at is
    /// kept: a `PutNode` that replaces an annotated subtree leaves the
    /// annotated node and its annotation behind (the INF-MERGE-03
    /// annotation-ghost shape — a separate finding, deliberately not
    /// changed here). The growth this stops is the unannotated one: the
    /// replaced subtree and the imported fragment nodes no root reaches.
    ///
    /// Returns the number of nodes removed. Fails only when a reachable
    /// node carries a dangling child reference (impossible in a validated
    /// module); on failure the arena is left untouched.
    pub(crate) fn prune_unreachable(&mut self) -> Result<usize, super::Error> {
        let count = self.nodes.len();
        if count == 0 {
            return Ok(0);
        }
        let mut seen = vec![false; count];
        let mut stack: Vec<NodeId> = self
            .roots()
            .into_iter()
            .filter(|id| !id.is_none() && id.index() < count)
            .collect();
        while let Some(id) = stack.pop() {
            if seen[id.index()] {
                continue;
            }
            seen[id.index()] = true;
            for child in self.nodes[id.index()].children() {
                if child.index() < count && !seen[child.index()] {
                    stack.push(child);
                }
            }
        }
        if seen.iter().all(|reached| *reached) {
            return Ok(0);
        }
        // Compact remap, preserving arena order: a survivor keeps its
        // relative position, so the renumbering is deterministic.
        let mut remap: Vec<NodeId> = vec![NodeId::NONE; count];
        let mut next = 0u32;
        for (index, reached) in seen.iter().enumerate() {
            if *reached {
                remap[index] = NodeId(next);
                next += 1;
            }
        }
        let map = |id: NodeId| -> Option<NodeId> {
            remap
                .get(id.index())
                .copied()
                .filter(|mapped| !mapped.is_none())
        };
        // Remap the survivors first: a failure must leave the arena
        // untouched, so nothing is swapped in until every node remaps.
        let mut nodes: Vec<Inode> = Vec::with_capacity(next as usize);
        for (index, node) in self.nodes.iter().enumerate() {
            if seen[index] {
                nodes.push(crate::canonical::remap_node(node, &remap)?);
            }
        }
        let root = self.root.and_then(map);
        let mut bindings = Vec::with_capacity(self.bindings.len());
        for (name, id) in &self.bindings {
            if let Some(id) = map(*id) {
                bindings.push((name.clone(), id));
            }
        }
        let mut annotations = Vec::with_capacity(self.annotations.len());
        for annotation in &self.annotations {
            let Some(subject) = map(annotation.node) else {
                continue;
            };
            let kind = match &annotation.kind {
                AnnotationKind::Constraint { source, expr } => {
                    let Some(expr) = map(*expr) else {
                        continue;
                    };
                    AnnotationKind::Constraint {
                        source: source.clone(),
                        expr,
                    }
                }
                kind => kind.clone(),
            };
            annotations.push(Annotation {
                node: subject,
                kind,
            });
        }
        let removed = count - nodes.len();
        self.nodes = nodes;
        self.root = root;
        self.bindings = bindings;
        self.annotations = annotations;
        Ok(removed)
    }

    /// Annotation-expression targets per subject, as a compressed sparse
    /// row: `targets[offsets[n]..offsets[n + 1]]` are the constraint
    /// expressions of node `n`'s annotations.
    ///
    /// CAND-R2-INF-DEC02-OPT-C: `check_acyclic` / `check_depth` used to
    /// walk node children only, so a hand-built module with an annotation
    /// cycle or a >128-edge annotation chain passed `validate_structure`.
    /// The annotation edges join the content edges in all three sweeps,
    /// mirroring `validate::Validated` (`annotation_expr_csr`,
    /// `check_acyclic`, `check_depth`, `check_annotation_depth`) and the
    /// encoder's `canonical::annotation_expr_csr`.
    /// A subject or expression at or past `count` is `Error::NodeRef`,
    /// like an out-of-range child (`validate_structure` already
    /// range-checks annotations before calling the sweeps, so this is
    /// belt-and-braces for a direct caller).
    ///
    /// CAND-R2-INF-DEC02-OPT-C-R1-L2 (LOW): with no Constraint
    /// annotation there is no annotation edge, so this returns empty
    /// vectors without allocating anything, mirroring the encoder's
    /// `check_annotation_graph` pre-CSR early return
    /// (canonical.rs:419-424, rework 9 finding #4). The sweeps treat
    /// an empty `offsets` as "no annotation edge" (`csr_range`), so a
    /// content-only module pays no CSR allocation in either sweep.
    /// (The wire `check_annotation_depth` early return is NOT the
    /// model here: it builds its CSR first and only skips the sweep,
    /// validate.rs:3010-3016.)
    fn annotation_expr_csr(&self, count: u32) -> Result<(Vec<u32>, Vec<u32>), super::Error> {
        use super::Error;
        // CAND-R2-INF-DEC02-OPT-C-R1-L2 (LOW): with no Constraint
        // annotation there is no annotation edge to index, so skip
        // the CSR arrays entirely -- offsets, targets, and the
        // cursor clone -- instead of allocating two node-sized u32
        // arrays per sweep for a graph that has no annotation edge.
        // This mirrors the encoder's pre-CSR early return; the
        // `#[cfg(test)]` note below therefore counts only calls
        // that proceed past this return.
        if !self
            .annotations
            .iter()
            .any(|annotation| matches!(&annotation.kind, AnnotationKind::Constraint { .. }))
        {
            return Ok((Vec::new(), Vec::new()));
        }
        #[cfg(test)]
        note_annotation_expr_csr_build();
        let mut offsets = vec![0u32; count as usize + 1];
        for annotation in &self.annotations {
            if let AnnotationKind::Constraint { .. } = &annotation.kind {
                if annotation.node.0 >= count {
                    return Err(Error::NodeRef(annotation.node.0));
                }
                let slot = &mut offsets[annotation.node.index()];
                *slot = slot.saturating_add(1);
            }
        }
        let mut running = 0u32;
        for slot in offsets.iter_mut() {
            let here = *slot;
            *slot = running;
            running = running.saturating_add(here);
        }
        let mut targets = vec![0u32; running as usize];
        let mut cursor = offsets.clone();
        for annotation in &self.annotations {
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                if annotation.node.0 >= count {
                    return Err(Error::NodeRef(annotation.node.0));
                }
                if expr.0 >= count {
                    return Err(Error::NodeRef(expr.0));
                }
                let slot = &mut cursor[annotation.node.index()];
                targets[*slot as usize] = expr.0;
                *slot = slot.saturating_add(1);
            }
        }
        Ok((offsets, targets))
    }

    /// Cycle detection over the derived dependency graph (Kahn sweep).
    ///
    /// The graph is the COMBINED graph: node children plus one
    /// subject -> expression (the reverse of the public dependency
    /// edge; longest path is unchanged) edge per Constraint annotation
    /// (CAND-R2-INF-DEC02-OPT-C), mirroring `validate::Validated` --
    /// a cycle through an annotation expression is a cycle here, even
    /// though `edges()` does not contain the edge.
    ///
    /// `count` must be the arena length (`self.nodes.len()`); any
    /// other value is rejected with `Error::InvalidArgument` at
    /// entry (CAND-R2-INF-DEC02-OPT-C-R1-L4): a count past the arena
    /// length used to panic when the Kahn queue peeled a phantom
    /// node id instead of failing closed.
    ///
    /// One child-list derivation per node, so a wide table stays linear; the
    /// sweep is iterative by construction, because a hostile 4M-node chain must
    /// not overflow the thread stack (`active-core` treats cycles as fatal, so
    /// this is a hard invariant, not a hint).
    pub fn check_acyclic(&self, count: u32) -> Result<(), super::Error> {
        use super::Error;
        // CAND-R2-INF-DEC02-OPT-C-R1-L4 (LOW): `count` sizes the
        // `incoming` array and seeds the Kahn queue, so a count past
        // the arena length used to panic at `self.nodes[node]`
        // ("index out of bounds: the len is 1 but the index is 1"
        // for a one-node module with count 2) instead of failing
        // closed. Reject any mismatch at entry; every in-tree caller
        // passes the exact arena length (`validate_structure`
        // derives it), and the parameter stays so the public
        // signature does not break.
        if count as usize != self.nodes.len() {
            return Err(Error::InvalidArgument("count must equal the node count"));
        }
        let (offsets, targets) = self.annotation_expr_csr(count)?;
        let mut incoming = vec![0u32; count as usize];
        for node in &self.nodes {
            for child in node.children() {
                if child.0 >= count {
                    return Err(Error::NodeRef(child.0));
                }
                let slot = &mut incoming[child.index()];
                *slot = slot.saturating_add(1);
            }
        }
        for target in &targets {
            let slot = &mut incoming[*target as usize];
            *slot = slot.saturating_add(1);
        }
        let mut queue: std::collections::VecDeque<u32> = incoming
            .iter()
            .enumerate()
            .filter(|(_, degree)| **degree == 0)
            .map(|(node, _)| node as u32)
            .collect();
        let mut processed = 0u32;
        while let Some(node) = queue.pop_front() {
            processed += 1;
            for child in self.nodes[node as usize].children() {
                let slot = &mut incoming[child.index()];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(child.0);
                }
            }
            // The annotation edges of this subject peel with its content
            // edges: every increment above has exactly one decrement here,
            // so a duplicate annotation (two identical edges) stays
            // balanced. `node` comes from the queue, so it is below
            // `count` and the CSR slice is in range.
            for target in &targets[csr_range(&offsets, node as usize)] {
                let slot = &mut incoming[*target as usize];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(*target);
                }
            }
        }
        if processed != count {
            // A node that could not be ordered depends on a cycle; report the
            // lowest one so the answer is stable.
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        Ok(())
    }

    /// Depth check over the derived dependency graph (topological sweep).
    ///
    /// The graph is the COMBINED graph: node children plus one
    /// subject -> expression (the reverse of the public dependency
    /// edge; longest path is unchanged) edge per Constraint annotation
    /// (CAND-R2-INF-DEC02-OPT-C), mirroring `validate::Validated` --
    /// a node's depth is its depth in the combined graph, so a long
    /// annotation chain counts against `max_depth` exactly as a long
    /// content chain does.
    ///
    /// Each edge is examined exactly once, so a wide or diamond-shaped graph is
    /// linear rather than polynomial.
    ///
    /// `max_depth` is a hard ceiling in the same sense as
    /// `Limits::max_depth`: depth is 1-based (a lone root has depth 1),
    /// and `0` is rejected with `Error::InvalidArgument` — there is no
    /// unlimited mode (INF-09). A `0` here used to mean "no ceiling",
    /// while `Limits::check` rejected `0` as invalid, so one value meant
    /// two opposite things and `prepare()` passed `0`: encode ran
    /// unbounded while decode refused anything deeper than
    /// `Limits::default().max_depth`. Every caller now passes a real
    /// ceiling; `prepare()` passes `Limits::default().max_depth`, so
    /// encode refuses what decode refuses.
    pub fn check_depth(&self, max_depth: u32) -> Result<(), super::Error> {
        use super::Error;
        // Zero is not a ceiling: it is rejected here, for every module
        // including an empty one, exactly as `Limits::check` rejects a
        // zero `max_depth` — the ceiling is a property of the argument,
        // not of the module, so the two can never disagree about what 0
        // means. Callers that used to pass 0 for "unlimited" must pass a
        // real ceiling (`Limits::default().max_depth`); there is no
        // unlimited mode anywhere in the crate.
        if max_depth == 0 {
            return Err(Error::InvalidArgument("max_depth must be non-zero"));
        }
        let count = self.nodes.len();
        if count == 0 {
            return Ok(());
        }
        let (offsets, targets) = self.annotation_expr_csr(count as u32)?;
        let mut incoming = vec![0u32; count];
        for node in &self.nodes {
            for child in node.children() {
                if child.index() >= count {
                    return Err(Error::NodeRef(child.0));
                }
                incoming[child.index()] = incoming[child.index()].saturating_add(1);
            }
        }
        for target in &targets {
            let slot = &mut incoming[*target as usize];
            *slot = slot.saturating_add(1);
        }
        let mut depth = vec![1u32; count];
        let mut queue: std::collections::VecDeque<u32> = incoming
            .iter()
            .enumerate()
            .filter(|(_, degree)| **degree == 0)
            .map(|(node, _)| node as u32)
            .collect();
        if queue.is_empty() {
            // Acyclicity runs first; stay total for a direct caller.
            return Err(Error::Cycle { node: 0 });
        }
        let mut processed = 0u32;
        while let Some(node) = queue.pop_front() {
            processed += 1;
            // Saturating: `depth` is bounded by the node count, so this
            // cannot wrap in practice (INF-L13 defence-in-depth); a wrap
            // would have turned a too-deep chain into a shallow one.
            let next = depth[node as usize].saturating_add(1);
            for child in self.nodes[node as usize].children() {
                if next > max_depth {
                    return Err(Error::Depth { limit: max_depth });
                }
                if next > depth[child.index()] {
                    depth[child.index()] = next;
                }
                let slot = &mut incoming[child.index()];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(child.0);
                }
            }
            // An annotation edge counts exactly as a content edge here:
            // the target's depth grows by one and the ceiling refuses it,
            // mirroring `validate::check_depth`.
            for target in &targets[csr_range(&offsets, node as usize)] {
                if next > max_depth {
                    return Err(Error::Depth { limit: max_depth });
                }
                if next > depth[*target as usize] {
                    depth[*target as usize] = next;
                }
                let slot = &mut incoming[*target as usize];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(*target);
                }
            }
        }
        if processed as usize != count {
            // Acyclicity runs first, so this is defensive; report the lowest
            // node that could not be ordered, like `check_acyclic`.
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        Ok(())
    }

    /// Absolute annotation-depth ceiling over the combined graph
    /// (third IR sweep).
    ///
    /// Mirrors `validate::Validated::check_annotation_depth`
    /// (CAND-R2-INF-DEC02-OPT-C-R1-S8): a weighted longest-path
    /// sweep in topological order (acyclicity runs first in
    /// `validate_structure`, so the peel below is total). Content
    /// edges do not grow an annotation chain -- a content child
    /// inherits its parent's depth (weight 0) -- while an
    /// annotation-expression target sits one deeper than its subject
    /// (weight +1). Depth starts at 0, as in the encoder's
    /// signature frames (the tie-break subject is depth 0): the
    /// 128th edge's target sits at depth 128, and the 129th edge's
    /// target would sit at 129 and trips the cap with
    /// `Error::Limit { kind: "annotation depth", limit: 128 }`,
    /// regardless of the `max_depth` the caller passed to
    /// `validate_structure` -- there is no ceiling argument here on
    /// purpose, because the ceiling is absolute.
    ///
    /// ANNOTATION/CONTENT ASYMMETRY (recorded per Bud's decision
    /// 2026-11-23 ~20:30): this sweep makes annotation depth
    /// absolute while content depth still follows the caller's
    /// ceiling (`check_depth` refuses only past `max_depth`). A
    /// 200-deep content chain passes `validate_structure` at 4096
    /// while a 200-edge annotation chain is refused there. The
    /// asymmetry is deliberate: the 128 cap is a property of
    /// annotation signatures (`canonical::
    /// MAX_ANNOTATION_SIGNATURE_DEPTH`), not of the caller's depth
    /// budget, and the encode and decode boundaries already enforce
    /// it -- this sweep only closes the gap for a hand-built
    /// in-memory module, which could otherwise pass
    /// `validate_structure` at a high caller ceiling. It is pinned
    /// by `tests/r2_inf_dec02_opt_c_r1_s8_tests.rs`
    /// (`dec02_opt_c_r1_s8_content_chain_still_follows_caller_ceiling`).
    ///
    /// Each edge is examined exactly once, so a wide or
    /// diamond-shaped graph is linear rather than polynomial, and
    /// the sweep is iterative by construction, like its siblings.
    pub fn check_annotation_depth(&self) -> Result<(), super::Error> {
        use super::Error;
        let count = self.nodes.len();
        if count == 0 {
            return Ok(());
        }
        let (offsets, targets) = self.annotation_expr_csr(count as u32)?;
        // With no constraint annotation there is no annotation edge
        // to check; skip the three node-sized vectors and the sweep
        // entirely. This mirrors the wire sweep's early return
        // (`validate::check_annotation_depth`), except the IR CSR
        // builder already returns empty vectors without building
        // anything in that case, so nothing is allocated at all here.
        if targets.is_empty() {
            return Ok(());
        }
        let mut incoming = vec![0u32; count];
        for node in &self.nodes {
            for child in node.children() {
                if child.index() >= count {
                    return Err(Error::NodeRef(child.0));
                }
                incoming[child.index()] = incoming[child.index()].saturating_add(1);
            }
        }
        for target in &targets {
            let slot = &mut incoming[*target as usize];
            *slot = slot.saturating_add(1);
        }
        // `depth` counts constraint-expression edges from the chain
        // head, as in the encoder (the tie-break subject is depth 0):
        // the head sits at depth 0, the 128th edge's target sits at
        // depth 128, and the 129th edge's target would sit at 129 and
        // trips the cap. Starting at 1 here (as `check_depth` does
        // for its own content-depth ceiling) would allow only 127
        // edges, refusing a module the encoder accepts -- the same
        // off-by-one the validator fixed in its own sweep (rework 7).
        let mut depth = vec![0u32; count];
        let mut queue: std::collections::VecDeque<u32> = incoming
            .iter()
            .enumerate()
            .filter(|(_, degree)| **degree == 0)
            .map(|(node, _)| node as u32)
            .collect();
        if queue.is_empty() {
            // Acyclicity runs first; stay total for a direct caller.
            return Err(Error::Cycle { node: 0 });
        }
        let mut processed = 0u32;
        while let Some(node) = queue.pop_front() {
            processed += 1;
            // Saturating: `depth` is bounded by the node count, so this
            // cannot wrap in practice (INF-L13 defence-in-depth); a wrap
            // would have turned a too-deep chain into a shallow one.
            let next = depth[node as usize].saturating_add(1);
            for child in self.nodes[node as usize].children() {
                // Content edges do not grow an annotation chain: the
                // child's weighted depth is the node's.
                if depth[node as usize] > depth[child.index()] {
                    depth[child.index()] = depth[node as usize];
                }
                let slot = &mut incoming[child.index()];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(child.0);
                }
            }
            // An annotation edge counts exactly one deeper than its
            // subject, mirroring `validate::check_annotation_depth`:
            // the target's depth grows by one and the absolute cap
            // refuses it, whatever the caller passed as `max_depth`.
            for target in &targets[csr_range(&offsets, node as usize)] {
                if next > crate::canonical::MAX_ANNOTATION_SIGNATURE_DEPTH as u32 {
                    return Err(Error::Limit {
                        kind: "annotation depth",
                        limit: crate::canonical::MAX_ANNOTATION_SIGNATURE_DEPTH as u64,
                    });
                }
                if next > depth[*target as usize] {
                    depth[*target as usize] = next;
                }
                let slot = &mut incoming[*target as usize];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(*target);
                }
            }
        }
        if processed as usize != count {
            // Acyclicity runs first, so this is defensive; report the lowest
            // node that could not be ordered, like `check_acyclic`.
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        Ok(())
    }

    /// Total string payload bytes (heap size before deduplication).
    /// Bytes of text the canonical string heap would carry.
    ///
    /// Covers node strings, binding names, annotation text and provenance text;
    /// the encoder interns all of them. It is an estimate for budgeting, not a
    /// wire size: interning deduplicates shared values.
    pub fn string_bytes(&self) -> u64 {
        let mut total = 0u64;
        let mut strings = Vec::new();
        for node in &self.nodes {
            node.strings(&mut strings);
        }
        total = total.saturating_add(
            strings
                .iter()
                .fold(0u64, |sum, text| sum.saturating_add(text.len() as u64)),
        );
        total = total.saturating_add(
            self.bindings
                .iter()
                .fold(0u64, |sum, (name, _)| sum.saturating_add(name.len() as u64)),
        );
        for annotation in &self.annotations {
            total = total.saturating_add(match &annotation.kind {
                AnnotationKind::Intent(text) => text.len() as u64,
                AnnotationKind::Constraint { source, .. } => source.len() as u64,
                AnnotationKind::AiImmutable(_) => 0,
            });
        }
        if let Some(provenance) = &self.provenance {
            for text in [
                provenance.producer.as_deref(),
                provenance.model.as_deref(),
                provenance.tool.as_deref(),
            ] {
                total = total.saturating_add(text.map_or(0, |text| text.len() as u64));
            }
            for entry in &provenance.entries {
                total = total.saturating_add(entry.key.len() as u64);
                if let ProvValue::Text(text) = &entry.value {
                    total = total.saturating_add(text.len() as u64);
                }
            }
        }
        total
    }

    /// Total decoded payload bytes this module holds, counted per reference.
    ///
    /// Every owned payload byte, once per node (or binding, annotation,
    /// provenance entry, extension) that holds it: a string referenced by N
    /// nodes is charged N times, a blob payload once per `Blob` node that
    /// carries it, a secret once per `Secret` node. That is the same per-use
    /// accounting `decode::check_decoded_budget` enforces on the wire form
    /// (INF-01) — decode clones each payload per reference, so the decoded
    /// module really holds this many bytes. Lengths only, no cloning (unlike
    /// [`Inode::strings`], which materialises the strings): this runs on
    /// untrusted fragments in the stream delta charge (INF-05) and must not
    /// allocate proportional to the payload it measures.
    ///
    /// Deliberate divergence from `decode::check_decoded_budget`: this counts
    /// payload bytes only, while the budget additionally charges one
    /// `Annotation` struct per annotation, one `ProvEntry` struct per
    /// provenance entry (R2-INF-DEC-03 rework 2, F1), one `(u64, Vec<u8>)`
    /// tuple per extension, one `(String, NodeId)` tuple per table or
    /// schema-table field, one `NodeId` per array child, one `InterpPart` per
    /// Interpolate part, the `String` slot of each constraint enum item
    /// (CAND-R2-INF-DEC-03-R3-F1-R1-F1), one `String` slot per type-enum
    /// member per referencing `SchemaField`, and one `(&str, NodeId)` tuple
    /// plus one `(String, NodeId)` tuple per binding (charged at their
    /// `size_of`) — a record with no string payload still allocates a full
    /// struct or tuple, so the budget bounds materialised memory and this
    /// function measures payload. Do not "fix" the difference by adding
    /// struct costs here: the stream delta charge needs a pure length sum.
    ///
    /// The string-carrying arms mirror `Inode::strings` plus the cases it
    /// does not cover (`Quantity` units, `Secret` bytes, `Blob` payloads,
    /// extension payloads); keep the two in sync when a payload-carrying
    /// variant is added.
    pub fn decoded_payload_bytes(&self) -> u64 {
        let mut total = 0u64;
        for node in &self.nodes {
            total = total.saturating_add(match node {
                Inode::Str(text) | Inode::Ident(text) => text.len() as u64,
                Inode::Table { fields } | Inode::SchemaTable { fields, .. } => fields
                    .iter()
                    .fold(0u64, |sum, (name, _)| sum.saturating_add(name.len() as u64)),
                Inode::Env { name, .. } => name.len() as u64,
                Inode::Quantity {
                    unit: UnitTag::Named(name),
                    ..
                } => name.len() as u64,
                Inode::Quantity { .. } => 0,
                Inode::Interpolate { parts } => parts.iter().fold(0u64, |sum, part| match part {
                    InterpPart::Literal(text) => sum.saturating_add(text.len() as u64),
                    InterpPart::Expr(_) => sum,
                }),
                Inode::Constrained { constraint, .. } => match constraint {
                    Constraint::Enum(items) => items
                        .iter()
                        .fold(0u64, |sum, item| sum.saturating_add(item.len() as u64)),
                    Constraint::Pattern(text) | Constraint::Custom(text) => text.len() as u64,
                    Constraint::MinMax { .. } | Constraint::Odd => 0,
                },
                Inode::Patch(op) => match op {
                    PatchOp::Set { path, .. } | PatchOp::Remove { path } => path.len() as u64,
                    PatchOp::Rename { from, to } => {
                        (from.len() as u64).saturating_add(to.len() as u64)
                    }
                },
                Inode::SchemaField(spec) => {
                    let mut sum = 0u64;
                    if let TypeSpec::Enum(items) = &spec.typ {
                        sum = items
                            .iter()
                            .fold(sum, |total, item| total.saturating_add(item.len() as u64));
                    }
                    if let Some(deprecated) = &spec.deprecated {
                        sum = sum.saturating_add(deprecated.len() as u64);
                    }
                    sum
                }
                Inode::Blob {
                    media_type,
                    payload,
                    ..
                } => (media_type.len() as u64)
                    .saturating_add(payload.as_ref().map_or(0, |bytes| bytes.len() as u64)),
                Inode::Secret(bytes) => bytes.len() as u64,
                _ => 0,
            });
        }
        total = total.saturating_add(
            self.bindings
                .iter()
                .fold(0u64, |sum, (name, _)| sum.saturating_add(name.len() as u64)),
        );
        for annotation in &self.annotations {
            total = total.saturating_add(match &annotation.kind {
                AnnotationKind::Intent(text) => text.len() as u64,
                AnnotationKind::Constraint { source, .. } => source.len() as u64,
                AnnotationKind::AiImmutable(_) => 0,
            });
        }
        if let Some(provenance) = &self.provenance {
            for text in [
                provenance.producer.as_deref(),
                provenance.model.as_deref(),
                provenance.tool.as_deref(),
            ] {
                total = total.saturating_add(text.map_or(0, |text| text.len() as u64));
            }
            for entry in &provenance.entries {
                total = total.saturating_add(entry.key.len() as u64);
                if let ProvValue::Text(text) = &entry.value {
                    total = total.saturating_add(text.len() as u64);
                }
            }
        }
        for (_, payload) in &self.extensions {
            total = total.saturating_add(payload.len() as u64);
        }
        total
    }
    /// Rebuild a module from decoded parts (used by the decoder and the
    /// stream reassembler).
    pub fn from_parts(
        nodes: Vec<Inode>,
        root: Option<NodeId>,
        bindings: Vec<(String, NodeId)>,
        mut annotations: Vec<Annotation>,
        provenance: Option<Provenance>,
    ) -> Self {
        annotations.sort_by(|a, b| {
            (a.node.0, annotation_order(&a.kind)).cmp(&(b.node.0, annotation_order(&b.kind)))
        });
        InfinityModule {
            nodes,
            root,
            bindings,
            annotations,
            provenance,
            extensions: Vec::new(),
        }
    }
}

fn annotation_order(kind: &AnnotationKind) -> u32 {
    match kind {
        AnnotationKind::Intent(_) => 0,
        AnnotationKind::Constraint { .. } => 1,
        AnnotationKind::AiImmutable(_) => 2,
    }
}

// Test-only count of the annotation-expression CSR builds
// `annotation_expr_csr` actually builds, per thread (same pattern
// as `ANNOTATION_GRAPH_SWEEPS` in canonical.rs): the IR sweeps
// must not build the CSR at all when no annotation is a constraint
// (CAND-R2-INF-DEC02-OPT-C-R1-L2, LOW) -- a content-only module
// used to allocate one node-sized u32 array per sweep plus a
// same-sized cursor clone, twice per `validate_structure` call,
// charged to neither `max_decoded_bytes` nor `max_working_bytes`.
// The counter is noted once per call that proceeds past the early
// return, so a test can prove the content-only module builds no
// CSR while a constrained module still builds it (once per sweep).
// The counter is compiled out entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static IR_ANNOTATION_EXPR_CSR_BUILDS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `IR_ANNOTATION_EXPR_CSR_BUILDS`.
#[cfg(test)]
fn annotation_expr_csr_builds() -> usize {
    IR_ANNOTATION_EXPR_CSR_BUILDS.with(|calls| calls.get())
}

/// Test-only increment of `IR_ANNOTATION_EXPR_CSR_BUILDS`: one call per
/// `annotation_expr_csr` call that proceeds past the early return.
#[cfg(test)]
fn note_annotation_expr_csr_build() {
    IR_ANNOTATION_EXPR_CSR_BUILDS.with(|calls| calls.set(calls.get() + 1));
}

/// Test-only reset of `IR_ANNOTATION_EXPR_CSR_BUILDS`.
/// A test that asserts on it must reset it first -- otherwise a
/// build run by an earlier test on the same thread leaks into the
/// reading (same reason as `reset_annotation_graph_sweeps`).
#[cfg(test)]
fn reset_annotation_expr_csr_builds() {
    IR_ANNOTATION_EXPR_CSR_BUILDS.with(|calls| calls.set(0));
}

/// The annotation-expression targets of `node` in the CSR built by
/// `annotation_expr_csr`: `offsets[node]..offsets[node + 1]`, or empty
/// when the CSR was skipped (CAND-R2-INF-DEC02-OPT-C-R1-L2: no
/// Constraint annotation, so `annotation_expr_csr` returns empty
/// vectors without allocating). An empty `offsets` means every node
/// has no annotation edge, so the range is empty for every node;
/// a non-empty `offsets` always has `count + 1` entries, so the
/// indexing below is in range for every node below `count`.
fn csr_range(offsets: &[u32], node: usize) -> std::ops::Range<usize> {
    if offsets.is_empty() {
        0..0
    } else {
        offsets[node] as usize..offsets[node + 1] as usize
    }
}

/// Builder helpers that keep the node graph consistent while constructing a
/// module by hand or from another IR.
#[derive(Debug, Default)]
pub struct ModuleBuilder {
    module: InfinityModule,
}

impl ModuleBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, node: Inode) -> NodeId {
        self.module.push(node)
    }

    pub fn root(&mut self, id: NodeId) -> &mut Self {
        self.module.set_root(Some(id));
        self
    }

    pub fn bind(&mut self, name: impl Into<String>, id: NodeId) -> &mut Self {
        self.module.bind(name, id);
        self
    }

    pub fn annotate(&mut self, node: NodeId, kind: AnnotationKind) -> &mut Self {
        self.module.annotate(node, kind);
        self
    }

    pub fn provenance(&mut self, provenance: Provenance) -> &mut Self {
        self.module.set_provenance(Some(provenance));
        self
    }

    pub fn build(self) -> InfinityModule {
        self.module
    }
}

#[cfg(test)]
mod tests {
    use super::{
        annotation_expr_csr_builds, reset_annotation_expr_csr_builds, AnnotationKind,
        InfinityModule, Inode,
    };

    /// CAND-R2-INF-DEC02-OPT-C-R1-L2 (LOW): the IR sweeps must not
    /// build the annotation-expression CSR at all when no annotation
    /// is a constraint. After the fix `annotation_expr_csr` returns
    /// empty vectors without allocating (mirroring the encoder's
    /// `check_annotation_graph` pre-CSR early return), and the three
    /// sweeps read the empty CSR as "no annotation edge" through
    /// `csr_range`. This test proves the skip (zero builds for an
    /// Intent-only module) and the guard (three builds - one per sweep -
    /// for a module with a constraint) through `validate_structure`,
    /// which runs all three sweeps in order once the range checks pass
    /// (CAND-R2-INF-DEC02-OPT-C-R1-S8 added the third sweep,
    /// `check_annotation_depth`, so the guard moved from two to three).
    #[test]
    fn content_only_module_builds_no_annotation_expr_csr() {
        // Rework 6 finding #8 (LOW): reset the thread counter first.
        reset_annotation_expr_csr_builds();
        // Intent-only module: no CSR must be built.
        let mut free = InfinityModule::new();
        let froot = free.push(Inode::Int(0));
        free.set_root(Some(froot));
        let fsubject = free.push(Inode::Array {
            elements: vec![froot],
        });
        free.annotate(fsubject, AnnotationKind::Intent("s".to_string()));
        free.validate_structure(u64::MAX, 4096)
            .expect("the Intent-only module must validate");
        assert_eq!(
            annotation_expr_csr_builds(),
            0,
            "CAND-R2-INF-DEC02-OPT-C-R1-L2: the content-only module must build no annotation-expression CSR"
        );
        // Constrained module: the CSR must still build (once per
        // sweep - the counter itself must work). The module is
        // acyclic: node `a` carries `Constraint { expr: b }`, and
        // `b` has no outgoing edge, so the combined graph has the
        // single annotation edge and validates.
        reset_annotation_expr_csr_builds();
        let mut constrained = InfinityModule::new();
        let a = constrained.push(Inode::Int(0));
        let b = constrained.push(Inode::Null);
        constrained.set_root(Some(a));
        constrained.annotate(
            a,
            AnnotationKind::Constraint {
                source: String::new(),
                expr: b,
            },
        );
        constrained
            .validate_structure(u64::MAX, 4096)
            .expect("the constrained acyclic module must validate");
        assert_eq!(
            annotation_expr_csr_builds(),
            3,
            "CAND-R2-INF-DEC02-OPT-C-R1-L2: the constrained module must still build the CSR once per sweep (the counter itself must work) -- three sweeps since CAND-R2-INF-DEC02-OPT-C-R1-S8"
        );
    }
}
