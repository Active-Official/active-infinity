//! Protobuf-wire interop projection.
//!
//! Active Infinity is the canonical form, and it is the form peers should
//! exchange. The rest of the world, however, speaks Protobuf: dashboards,
//! queues, analytics, tracing pipelines and every language with a generated
//! client. This module renders a module into protobuf wire format so those
//! consumers can read Active data without implementing the AINF layout, and so
//! an Active producer can feed existing infrastructure directly.
//!
//! The projection is **redacted by construction**: it is built from the same
//! [`crate::interop::Projected`] tree as the JSON projection, so secrets are
//! replaced by [`crate::interop::SECRET_MARKER`] before a single byte is
//! written. Blob payloads never leave the module; only their identity does.
//!
//! # Schema
//!
//! The shipped schema is `proto/active/infinity/v1/module.proto`.
//! The test `shipped_proto_agrees_with_the_documented_schema_and_the_encoder`
//! checks the file and this block agree field for field (INF-PROTOBUF-03).
//!
//! ```proto
//! syntax = "proto3";
//! package active.infinity.v1;
//!
//! message Module {
//!   bytes content_hash = 1;   // Blake3-256 of the redacted canonical AINF image
//!   uint64 total_size = 2;    // redacted canonical AINF image size in bytes
//!   Value root = 3;           // omitted when the module has no root
//!   repeated Binding bindings = 4;
//!   Provenance provenance = 5; // omitted when absent
//!   repeated Annotation annotations = 6;
//!   repeated Extension extensions = 7;
//!   uint32 format_version = 8; // projection format version, currently 2
//!                              // (INF-PROTOBUF-03); always emitted, last.
//!                              // A reader MUST refuse a projection whose
//!                              // format_version is missing or is not 2 --
//!                              // never silently accept a newer layout.
//! }
//!
//! message Binding { string name = 1; Value value = 2; }
//!
//! message Annotation {
//!   uint32 subject = 1;      // node id
//!   oneof kind {
//!     string intent = 2;     // documentation only
//!     Constraint constraint = 3;
//!     bool ai_immutable = 4;
//!   }
//!   string subject_path = 5; // dotted path of the subject, when it is
//!                            // resolvable from the root or a binding
//!                            // ("" is the module root); omitted when the
//!                            // subject has no such path, so a consumer can
//!                            // tell "the root" from "unresolvable here"
//! }
//! message Constraint {
//!   string source = 1;
//!   uint32 expr = 2;         // node id
//!   string expr_path = 3;    // dotted path of the expr, same rules as
//!                            // Annotation.subject_path
//! }
//!
//! message Provenance {
//!   string producer = 1;     // omitted when absent (INF-PROTOBUF-02)
//!   uint64 timestamp_ms = 2;
//!   string model = 3;        // omitted when absent (INF-PROTOBUF-02)
//!   string tool = 4;         // omitted when absent (INF-PROTOBUF-02)
//!   bytes parent = 5;        // omitted when absent (32 bytes when present)
//!   repeated Entry entries = 6;
//!   message Entry {
//!     string key = 1;
//!     oneof value {
//!       string text = 2;
//!       sint64 integer = 3;
//!       bool flag = 4;
//!       bytes hash = 5;      // 32 bytes
//!     }
//!   }
//! }
//!
//! message Extension { uint64 tag = 1; bytes payload = 2; }
//!
//! message Value {
//!   oneof kind {
//!     Null null_value = 1;
//!     bool boolean = 2;
//!     sint64 integer = 3;
//!     double float = 4;
//!     string text = 5;
//!     Ms duration_ms = 6;
//!     Quantity quantity = 7;
//!     List list = 8;
//!     Record record = 9;
//!     Blob blob = 10;
//!     Env env = 11;
//!     Expr expr = 12;
//!   }
//! }
//! message Null {}
//! message Ms { uint64 ms = 1; }
//! message Quantity { Value value = 1; string unit = 2; }
//! message List { repeated Value items = 1; }
//! message Record { repeated Field fields = 1; }
//! message Field { string name = 1; Value value = 2; }
//! message Blob {
//!   bytes blake3 = 1;        // 32 bytes
//!   uint64 size = 2;
//!   string media_type = 3;
//!   bool tainted = 4;
//! }
//! message Env { string name = 1; Value default = 2; } // omitted when the Env has no default
//! message Expr { string kind = 1; }
//! ```
//!
//! # Encoding rules
//!
//! Rewriting a module always produces identical bytes, which lets consumers
//! hash, cache and diff the projection:
//!
//! - fields are emitted in ascending field-number order (`#[prost]`-generated
//!   structs parse it, and so does every conformant reader);
//! - scalar fields are emitted even when they equal the proto3 default, so the
//!   encoding is injective for the projected tree;
//! - the projection format version (`Module.format_version`, field 8) is
//!   always emitted, last, with the current value 2 (INF-PROTOBUF-03);
//!   a reader MUST refuse a projection whose version is missing or is not
//!   2, so a reader that understands only version 2 refuses newer bytes
//!   instead of misreading them;
//! - absent optional messages (`root`, `provenance`), absent optional
//!   provenance strings (`producer`, `model`, `tool`, INF-PROTOBUF-02) and
//!   empty repeated fields are omitted;
//! - varints are minimal, `sint64` uses zig-zag, `double` is little-endian
//!   IEEE-754, and every length prefix is exact;
//! - the projection is built from the *canonical* module (the decode of its own
//!   encoded image), so logically equal modules project to identical bytes and
//!   bindings, annotations and extensions come out in canonical order;
//! - a module whose opaque extension payload contains a secret literal is
//!   refused: the projection must not copy secret material it cannot redact
//!   without corrupting an opaque payload.

use crate::encode::{encode, hash_image};
use crate::error::{Error, Result};
use crate::interop::{
    first_entry_per_key, project_node_with, redact_within, redacted_value_within, secret_bytes,
    secret_table, Projected,
};
use crate::ir::{AnnotationKind, InfinityModule, Inode, NodeId, ProvValue};
use crate::merge::escape_field;
use std::collections::BTreeSet;

// ---------------------------------------------------------------------------
// wire primitives
// ---------------------------------------------------------------------------

const WIRE_VARINT: u8 = 0;
const WIRE_DOUBLE: u8 = 1;
const WIRE_LEN: u8 = 2;

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn tag(out: &mut Vec<u8>, field: u32, wire: u8) {
    varint(out, (u64::from(field) << 3) | u64::from(wire));
}

fn uint(out: &mut Vec<u8>, field: u32, value: u64) {
    tag(out, field, WIRE_VARINT);
    varint(out, value);
}

fn sint(out: &mut Vec<u8>, field: u32, value: i64) {
    tag(out, field, WIRE_VARINT);
    varint(out, ((value << 1) ^ (value >> 63)) as u64);
}

fn boolean(out: &mut Vec<u8>, field: u32, value: bool) {
    tag(out, field, WIRE_VARINT);
    varint(out, u64::from(value));
}

fn double(out: &mut Vec<u8>, field: u32, value: f64) {
    tag(out, field, WIRE_DOUBLE);
    out.extend_from_slice(&value.to_bits().to_le_bytes());
}

fn bytes(out: &mut Vec<u8>, field: u32, value: &[u8]) {
    tag(out, field, WIRE_LEN);
    varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn string(out: &mut Vec<u8>, field: u32, value: &str) {
    bytes(out, field, value.as_bytes());
}

fn message(out: &mut Vec<u8>, field: u32, body: &[u8], work: &mut usize) -> Result<()> {
    // Every nested message is built in its own buffer and copied into the
    // parent, so cost is depth x payload. The byte ceilings bound the result but
    // not the copying: a deep chain sharing one large string measured 15.6 s at
    // 110 KB (cross-cutting pass 1, #4). Charge the copy and refuse past the
    // ceiling instead of stalling.
    *work = work.saturating_add(body.len());
    if *work > MAX_PROTOBUF_WORK {
        return Err(Error::Limit {
            kind: "protobuf work bytes",
            limit: MAX_PROTOBUF_WORK as u64,
        });
    }
    bytes(out, field, body);
    Ok(())
}

/// Refuse before materialising a body whose estimated size already exceeds
/// the remaining copy-work budget (R2-INF-PB-01).
///
/// `message()` charges every body after it is built, so a body bigger than
/// the remaining budget would be allocated in full before the refusal
/// fired. This check runs first, with the identical error
/// (`Error::Limit { kind: "protobuf work bytes" }`), so the refusal fires
/// without the allocation. It is a check only, never an advance charge:
/// the exact per-copy charges in `message()` still enforce the ceiling, so
/// a body that fits the remaining budget is charged exactly as before.
/// The estimate is a safe over-estimate of the encoded size (see
/// `projected_size` and the per-site estimates below), so the refusal can
/// only trigger for a body within the over-estimate slack (a few bytes per
/// tree node) of the remaining budget — the same conservatism the existing
/// half-cap bytes pre-check already applies.
fn precharge_work(estimated: usize, work: usize) -> Result<()> {
    if estimated > MAX_PROTOBUF_WORK.saturating_sub(work) {
        return Err(Error::Limit {
            kind: "protobuf work bytes",
            limit: MAX_PROTOBUF_WORK as u64,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// value tree
// ---------------------------------------------------------------------------

fn encode_value(value: &Projected, out: &mut Vec<u8>, work: &mut usize) -> Result<()> {
    // Iterative (INF-INTEROP-08): the old recursion followed the `Projected`
    // tree one frame per level, so encoding a legal 4095-deep projection
    // recursed 4095 frames. An explicit task stack replaces it: an `Encode`
    // task renders one node (a leaf pushes its encoding onto `done`, a
    // composite pushes a wrap task and its children's `Encode` tasks in
    // reverse), and a wrap task pops its children's encodings -- in order --
    // and wraps them exactly as the recursive version did, calling
    // `message()` in the same order, so the `MAX_PROTOBUF_WORK` charges and
    // the bytes are unchanged.
    enum Task<'a> {
        Encode(&'a Projected),
        WrapQuantity { unit: &'a str },
        WrapArray { count: usize },
        WrapRecord { keys: Vec<&'a str> },
        WrapEnv { name: &'a str, has_default: bool },
    }
    let mut tasks = vec![Task::Encode(value)];
    let mut done: Vec<Vec<u8>> = Vec::new();
    while let Some(task) = tasks.pop() {
        match task {
            Task::Encode(value) => match value {
                Projected::Null => {
                    let mut buf = Vec::new();
                    message(&mut buf, 1, &[], work)?;
                    done.push(buf);
                }
                Projected::Bool(flag) => {
                    let mut buf = Vec::new();
                    boolean(&mut buf, 2, *flag);
                    done.push(buf);
                }
                Projected::Int(number) => {
                    let mut buf = Vec::new();
                    sint(&mut buf, 3, *number);
                    done.push(buf);
                }
                Projected::Float(number) => {
                    let mut buf = Vec::new();
                    double(&mut buf, 4, *number);
                    done.push(buf);
                }
                Projected::Text(text) => {
                    let mut buf = Vec::new();
                    string(&mut buf, 5, text);
                    done.push(buf);
                }
                Projected::DurationMs(ms) => {
                    let mut body = Vec::new();
                    uint(&mut body, 1, *ms);
                    let mut buf = Vec::new();
                    message(&mut buf, 6, &body, work)?;
                    done.push(buf);
                }
                Projected::Quantity(value, unit) => {
                    tasks.push(Task::WrapQuantity { unit });
                    tasks.push(Task::Encode(value));
                }
                Projected::Array(items) => {
                    tasks.push(Task::WrapArray { count: items.len() });
                    for item in items.iter().rev() {
                        tasks.push(Task::Encode(item));
                    }
                }
                Projected::Record(fields) => {
                    let keys = fields.iter().map(|(name, _)| name.as_str()).collect();
                    tasks.push(Task::WrapRecord { keys });
                    for (_, value) in fields.iter().rev() {
                        tasks.push(Task::Encode(value));
                    }
                }
                Projected::Blob {
                    hash,
                    size,
                    media_type,
                    tainted,
                } => {
                    let mut body = Vec::new();
                    bytes(&mut body, 1, hash);
                    uint(&mut body, 2, *size);
                    string(&mut body, 3, media_type);
                    boolean(&mut body, 4, *tainted);
                    let mut buf = Vec::new();
                    message(&mut buf, 10, &body, work)?;
                    done.push(buf);
                }
                Projected::Env { name, default } => {
                    tasks.push(Task::WrapEnv {
                        name,
                        has_default: default.is_some(),
                    });
                    if let Some(default) = default {
                        tasks.push(Task::Encode(default));
                    }
                }
                Projected::Expr(kind) => {
                    let mut body = Vec::new();
                    string(&mut body, 1, kind);
                    let mut buf = Vec::new();
                    message(&mut buf, 12, &body, work)?;
                    done.push(buf);
                }
            },
            Task::WrapQuantity { unit } => {
                let inner = done
                    .pop()
                    .expect("a Quantity wrap always has one child encoding");
                let mut body = Vec::new();
                message(&mut body, 1, &inner, work)?;
                string(&mut body, 2, unit);
                let mut buf = Vec::new();
                message(&mut buf, 7, &body, work)?;
                done.push(buf);
            }
            Task::WrapArray { count } => {
                let mut children = Vec::with_capacity(count);
                for _ in 0..count {
                    children.push(
                        done.pop()
                            .expect("an Array wrap always has one encoding per element"),
                    );
                }
                children.reverse();
                let mut body = Vec::new();
                for encoded in &children {
                    message(&mut body, 1, encoded, work)?;
                }
                let mut buf = Vec::new();
                message(&mut buf, 8, &body, work)?;
                done.push(buf);
            }
            Task::WrapRecord { keys } => {
                let count = keys.len();
                let mut children = Vec::with_capacity(count);
                for _ in 0..count {
                    children.push(
                        done.pop()
                            .expect("a Record wrap always has one encoding per field"),
                    );
                }
                children.reverse();
                let mut body = Vec::new();
                for (name, encoded) in keys.into_iter().zip(children) {
                    let mut field = Vec::new();
                    string(&mut field, 1, name);
                    message(&mut field, 2, &encoded, work)?;
                    message(&mut body, 1, &field, work)?;
                }
                let mut buf = Vec::new();
                message(&mut buf, 9, &body, work)?;
                done.push(buf);
            }
            Task::WrapEnv { name, has_default } => {
                let mut body = Vec::new();
                string(&mut body, 1, name);
                // Additive field 2 (INF-INTEROP-06): the projected default, as
                // a nested Value. Omitted when the Env has no default, so an
                // Env without one encodes byte-identically to before, and a
                // reader built against the old schema skips the field.
                if has_default {
                    let encoded = done
                        .pop()
                        .expect("an Env wrap with a default always has one child encoding");
                    message(&mut body, 2, &encoded, work)?;
                }
                let mut buf = Vec::new();
                message(&mut buf, 11, &body, work)?;
                done.push(buf);
            }
        }
    }
    let encoded = done
        .pop()
        .expect("the root Encode always leaves one buffer");
    out.extend_from_slice(&encoded);
    Ok(())
}

// ---------------------------------------------------------------------------
// module
// ---------------------------------------------------------------------------

/// Current projection format version, emitted as `Module.format_version`
/// (field 8) by [`to_protobuf`] (INF-PROTOBUF-03).
///
/// A reader MUST refuse a projection whose `format_version` is missing or
/// is not this value: the field exists so a future layout can change
/// without old readers silently misreading it. The value is deliberately
/// separate from the AINF image version -- it versions this projection
/// only, and the `content_hash` (Blake3 of the redacted canonical AINF
/// image) is unaffected by it.
///
/// Version 2 (R2-INF-CANON-02 rework 3 F3): version 1 described the
/// caller's original image, but since Option A the envelope hash and
/// size describe the REDACTED image (`canonical_redacted`), whose bytes
/// differ whenever a label contains a secret -- a 2.4.1 and a 2.4.2
/// projection of the same module carried different `content_hash` /
/// `total_size` under the same version. Version 2 names the redacted
/// envelope, so a consumer comparing against the original image can
/// tell the two apart instead of silently failing verification.
pub const PROTOBUF_FORMAT_VERSION: u32 = 2;

/// Largest projection this function will build, in bytes.
///
/// The node budget bounds the tree shape, not the bytes: every expanded node
/// carries text, and a shared DAG can expand to a tree. A projection past this
/// ceiling is refused with `infinity/limit` instead of growing until the
/// process aborts.
pub const MAX_PROTOBUF_BYTES: usize = 1 << 30;

/// Total bytes this projection will copy while nesting, before it refuses.
///
/// Every nested message is copied into its parent; a chain of depth `d` over a
/// payload of `p` bytes costs `d * p`. The result ceiling does not bound that
/// work, so it is charged here.
pub const MAX_PROTOBUF_WORK: usize = 64 << 20;

/// Project `module` into protobuf wire format.
///
/// The result is deterministic and redacted. The `content_hash` field is the
/// Blake3-256 of the redacted canonical AINF image — the image this projection
/// is built from, not the caller's original module — so a consumer can request
/// or verify those bytes with [`validate()`](crate::validate::validate) and the
/// usual content addressing.
///
/// The projection is built from the *canonical* module (the decode of its own
/// encoded image), so two logically equal modules — which share their AINF
/// bytes and hash — also share their projection bytes. Bindings, annotations and
/// extensions therefore come out in canonical order.
///
/// A module that cannot be encoded canonically (a cycle, a dangling reference,
/// a duplicate binding) is refused instead of being projected approximately, and
/// so is a module whose opaque extension payload contains a copy of a secret
/// literal: that copy would otherwise leave through the projection.
///
/// The module is redacted in memory first (R2-INF-CANON-02, Option A): a
/// whole secret used as a structural label would make the original
/// unencodable, so the projection redacts before it encodes and is a view
/// of the redacted image.
///
/// Loss table: this projection is lossy by design, and it differs from the
/// JSON projection in its envelope -- it carries bindings, annotations,
/// provenance and extensions; JSON carries value, bindings, annotations and
/// provenance but not extensions (R2-INF-IOP-01). The
/// full per-projection loss table is the canonical one in the
/// `to_redacted_json` documentation (INF-INTEROP-06); this function
/// points there instead of repeating it. An `Env` default travels here
/// as `Env.default` (field 2, additive per spec §4.2), omitted when the
/// `Env` has no default.
///
/// Annotation subjects and constraint expressions are node ids in the
/// canonical AINF numbering, which a protobuf-only consumer cannot
/// resolve -- so each annotation also carries the subject's dotted path
/// (`Annotation.subject_path`, field 5) and each constraint the expr's
/// path (`Constraint.expr_path`, field 3), both additive (INF-PROTOBUF-01).
/// A path walks `Table` / `SchemaTable` fields from the module root, or
/// names a binding in one segment, using the `merge.rs` escaping, so a
/// non-empty path resolves through [`crate::interop::resolve_path`]; the
/// root itself is the empty path, naming the `Module` message's root value
/// directly (`resolve_path` has no spelling for the root). A subject with
/// no such path -- reachable only through
/// an array element, a `Ref` or another wrapper, or only as an annotation
/// subject -- carries no path field: omission means "unresolvable from
/// this projection", distinct from the empty path. Path segments are
/// redacted like the projected record keys, so a path never leaks secret
/// material a field name happens to contain.
///
/// Format version: every projection carries `format_version = 2` as its
/// last field (`Module` field 8, INF-PROTOBUF-03). A reader MUST refuse a
/// projection whose version is missing (bytes written before versions
/// existed) or is not 2 -- never silently accept a newer layout. A reader
/// built from the pre-version schema skips field 8 as an unknown field,
/// so old consumers keep parsing; only a reader that requires the
/// contract refuses old bytes, which is deliberate. The version field
/// does not change `content_hash`: the hash covers the redacted canonical
/// AINF image, and the image carries no version field of its own in this
/// projection. Projection bytes grow by exactly two bytes per module.
pub fn to_protobuf(module: &InfinityModule) -> Result<Vec<u8>> {
    // R2-INF-PB-01, layer 1 (early): refuse before the canonicalisation
    // preamble when the projected tree already exceeds the whole work
    // budget. This function redacts, encodes and decodes the module first
    // (CANON-02 Option A, below), and that preamble alone transiently
    // holds ~3x the input — a refused projection would pay it before the
    // projection-phase pre-charges below ever ran (measured: the preamble
    // contributes ~117,444 KiB of peak for the 40 MB shared-string shape,
    // while the projection phase adds ~52 KiB once the walk refuses).
    // The walk estimates the tree from the caller's module: the canonical
    // tree has the same reachable shape, and the layer-1 call below
    // re-checks on the canonical module while layer 2 re-checks on the
    // built tree, so any mismatch falls back to those. Extensions are
    // estimated alongside the tree (payload length + 24 each, accumulated):
    // the preamble copies the whole module, extensions included, and the
    // tree walk has nothing to bound for them. The
    // redact-in-memory-first step itself is untouched — it still runs,
    // unchanged, for every projection the walk passes. The work budget is
    // whole here (no charge has happened yet), hence the explicit 0.
    {
        let caller_secrets = secret_table(module);
        let caller_placeholder = crate::interop::hiding_placeholder(&caller_secrets);
        if let Some(root) = module.root() {
            if let Some(estimate) =
                projected_tree_estimate(module, root, &caller_secrets, caller_placeholder)
            {
                precharge_work(estimate, 0)?;
            }
        }
        for (_, id) in module.bindings() {
            if let Some(estimate) =
                projected_tree_estimate(module, *id, &caller_secrets, caller_placeholder)
            {
                precharge_work(estimate, 0)?;
            }
        }
        // R2-INF-PB-01, follow-up: accumulate the extension payloads and
        // refuse against the whole budget when the total exceeds it. The
        // accumulation matters: no single extension need exceed the ceiling
        // for the total to do so (two 40 MB extensions are 80 MB against
        // a 64 MiB budget). The +24 per extension is the same tag/length
        // overhead as the layer-2 extension pre-charge below. Per-site,
        // like the root/binding walks above: the layer-2 pre-charge stays
        // the backstop for cross-site totals and estimate gaps.
        let mut extension_estimate = 0usize;
        for (_, payload) in module.extensions() {
            extension_estimate = extension_estimate
                .saturating_add(payload.len())
                .saturating_add(24);
        }
        precharge_work(extension_estimate, 0)?;
    }
    // Redact in memory first (R2-INF-CANON-02, Option A): the canonical
    // encode refuses a whole secret used as a structural label, so the
    // projection must redact before it encodes, not after. The envelope
    // hash and image length below therefore describe the REDACTED image --
    // the image this projection actually projects -- not the caller's
    // original module. The redaction keeps secret nodes and their locator
    // subtrees, so the projection still sees them for taint and the
    // encode still promotes the locators; the re-encode of the canonical
    // redacted module is the fixed point, so the envelope describes the
    // same bytes `canonical_redacted` produced.
    let redacted = crate::interop::canonical_redacted(module)?;
    let image = encode(&redacted)?;
    let hash = hash_image(&image)?;
    let canonical = crate::decode::decode(&image)?;
    let module = &canonical;
    let secrets = secret_table(module);
    // Dotted paths for annotation subjects and constraint exprs
    // (INF-PROTOBUF-01), resolved over the canonical module.
    let paths = node_paths(module, &secrets);
    // The extension check is byte-level, so it compares against the raw secret
    // bytes, not their lossy text form.
    let raw_secrets = secret_bytes(module);

    let mut out = Vec::new();
    let mut work = 0usize;
    bytes(&mut out, 1, &hash);
    uint(&mut out, 2, image.len() as u64);
    check_size(&out)?;

    // One budget for the whole projection: a binding that aliases the root's
    // DAG must not get a fresh 100k allowance per binding.
    let mut budget = 0usize;
    let mut redaction = crate::interop::PROJECTION_REDACTION_BUDGET;
    let mut projection_bytes = 256usize << 20;
    let placeholder = crate::interop::hiding_placeholder(&secrets);
    let mut binding_names: BTreeSet<String> = BTreeSet::new();
    if let Some(root) = module.root() {
        // R2-INF-PB-01, layer 1: refuse before the projected tree is built
        // when the tree itself already exceeds the remaining work budget.
        // `project_node_with` expands the DAG into a tree with one copy per
        // reference, so the tree of a refused projection can itself be
        // ~120 MB; the layer-2 pre-charge below only bounds the body built
        // from the tree. When the walk cannot complete within the projection
        // budgets it returns None and the pre-charge is skipped — the
        // existing machinery then refuses with its own kind.
        if let Some(estimate) = projected_tree_estimate(module, root, &secrets, placeholder) {
            precharge_work(estimate, work)?;
        }
        let value = project_node_with(
            module,
            root,
            &secrets,
            &raw_secrets,
            placeholder,
            &mut budget,
            &mut redaction,
            &mut projection_bytes,
        )?;
        // The body is built before its length prefix, so the peak is the body
        // plus the finished buffer. A value that could not fit half the cap is
        // refused before either allocation.
        let size = projected_size(&value);
        if size > MAX_PROTOBUF_BYTES / 2 {
            return Err(Error::Limit {
                kind: "protobuf projection bytes",
                limit: MAX_PROTOBUF_BYTES as u64,
            });
        }
        // R2-INF-PB-01: pre-charge the work ceiling before the body is
        // built. Without this, `encode_value` materialised the whole body
        // (and the per-copy charges inside it only tripped mid-build), so a
        // refused projection transiently allocated ~its full body first.
        precharge_work(size, work)?;
        let mut body = Vec::new();
        encode_value(&value, &mut body, &mut work)?;
        check_size(&body)?;
        message(&mut out, 3, &body, &mut work)?;
        check_size(&out)?;
    }

    for (name, id) in module.bindings() {
        // R2-INF-PB-01, layer 1: same pre-charge as the root, per binding.
        if let Some(estimate) = projected_tree_estimate(module, *id, &secrets, placeholder) {
            precharge_work(estimate, work)?;
        }
        let value = project_node_with(
            module,
            *id,
            &secrets,
            &raw_secrets,
            placeholder,
            &mut budget,
            &mut redaction,
            &mut projection_bytes,
        )?;
        let size = projected_size(&value);
        if size > MAX_PROTOBUF_BYTES / 2 {
            return Err(Error::Limit {
                kind: "protobuf projection bytes",
                limit: MAX_PROTOBUF_BYTES as u64,
            });
        }
        let mut binding = Vec::new();
        let name = redact_within(name, &secrets, &mut redaction)?;
        if !binding_names.insert(name.clone()) {
            // Two bindings that redact to one name would be one key twice in
            // the projection; refuse rather than silently merge them.
            return Err(Error::Encode("two binding names redact to the same key"));
        }
        // R2-INF-PB-01: same pre-charge as the root, for the binding body:
        // the encoded value plus the name field and the tag/length
        // overhead of both fields, before either is built.
        precharge_work(size.saturating_add(name.len()).saturating_add(16), work)?;
        string(&mut binding, 1, &name);
        let mut encoded = Vec::new();
        encode_value(&value, &mut encoded, &mut work)?;
        check_size(&encoded)?;
        message(&mut binding, 2, &encoded, &mut work)?;
        message(&mut out, 4, &binding, &mut work)?;
        check_size(&out)?;
    }

    if let Some(prov) = module.provenance() {
        // R2-INF-PB-01: pre-charge the provenance body before it is built.
        precharge_work(provenance_estimate(prov), work)?;
        message(
            &mut out,
            5,
            &encode_provenance(prov, &secrets, &mut redaction, &mut work)?,
            &mut work,
        )?;
        check_size(&out)?;
    }

    for annotation in module.annotations() {
        // R2-INF-PB-01: pre-charge the annotation body before it is built.
        precharge_work(annotation_estimate(annotation, &paths), work)?;
        message(
            &mut out,
            6,
            &encode_annotation(annotation, &paths, &secrets, &mut redaction, &mut work)?,
            &mut work,
        )?;
        check_size(&out)?;
    }

    let mut scan_work = 0usize;

    for (tag, payload) in module.extensions() {
        if carries_secret(payload, &raw_secrets, &mut scan_work)? {
            return Err(Error::Encode(
                "extension payload carries secret material; a projection must not copy it",
            ));
        }
        // R2-INF-PB-01: pre-charge the extension body before it is built:
        // the payload is copied verbatim, so its length plus the tag/length
        // overhead of both fields is the body size.
        precharge_work(payload.len().saturating_add(24), work)?;
        let mut extension = Vec::new();
        uint(&mut extension, 1, *tag);
        bytes(&mut extension, 2, payload);
        message(&mut out, 7, &extension, &mut work)?;
        check_size(&out)?;
    }

    // INF-PROTOBUF-03: the projection format version, always emitted and
    // last, so the fields stay in ascending order. Two bytes (tag 0x40,
    // value 2). The content_hash above is unchanged by this field: it
    // covers the redacted canonical AINF image, not the projection.
    uint(&mut out, 8, u64::from(PROTOBUF_FORMAT_VERSION));
    check_size(&out)?;

    Ok(out)
}

/// Upper bound on the encoded size of a projected value.
///
/// Every field costs one tag byte plus a varint length, and text dominates the
/// payload, so this is a safe over-estimate that never under-counts.
///
/// Iterative (INF-INTEROP-08): the old recursion followed the `Projected`
/// tree one frame per level; an explicit stack replaces it. The total is
/// unchanged -- addition is order-independent, and every arm contributes
/// exactly what the recursive version contributed.
fn projected_size(value: &Projected) -> usize {
    let mut total = 0usize;
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Projected::Null | Projected::Bool(_) | Projected::Int(_) | Projected::Float(_) => {
                total = total.saturating_add(16);
            }
            Projected::Text(text) => {
                total = total.saturating_add(8).saturating_add(text.len());
            }
            Projected::Env { name, default } => {
                total = total.saturating_add(8).saturating_add(name.len());
                if let Some(default) = default {
                    total = total.saturating_add(8);
                    stack.push(default);
                }
            }
            Projected::Expr(text) => {
                total = total.saturating_add(8).saturating_add(text.len());
            }
            Projected::DurationMs(_) => {
                total = total.saturating_add(16);
            }
            Projected::Quantity(inner, unit) => {
                total = total.saturating_add(16).saturating_add(unit.len());
                stack.push(inner);
            }
            Projected::Array(items) => {
                total = total.saturating_add(8);
                for item in items {
                    total = total.saturating_add(8);
                    stack.push(item);
                }
            }
            Projected::Record(fields) => {
                total = total.saturating_add(8);
                for (key, value) in fields {
                    total = total.saturating_add(8).saturating_add(key.len());
                    stack.push(value);
                }
            }
            Projected::Blob { media_type, .. } => {
                total = total.saturating_add(80).saturating_add(media_type.len());
            }
        }
    }
    total
}

fn check_size(out: &[u8]) -> Result<()> {
    if out.len() > MAX_PROTOBUF_BYTES {
        return Err(Error::Limit {
            kind: "protobuf projection bytes",
            limit: MAX_PROTOBUF_BYTES as u64,
        });
    }
    Ok(())
}

/// Upper bound on the projected size of the value rooted at `id`, estimated
/// by walking the canonical module DAG without building the projected tree
/// (R2-INF-PB-01, layer 1).
///
/// Layer 2 (`precharge_work` on `projected_size`, in `to_protobuf`) bounds
/// the body built *from* the tree, but the tree itself is the first big
/// allocation: `project_node_with` expands the DAG into a tree with one copy
/// per reference, so a refused projection's tree can itself be ~120 MB (one
/// 40 MB string shared by 3 fields). This walk estimates that tree's size
/// before it is built, so the refusal can fire before either allocation.
///
/// The walk mirrors `build_projected` (interop.rs) arm for arm — the same
/// edges followed, the same per-arm allowances as `projected_size` — but it
/// allocates nothing: an explicit stack of `(NodeId, depth)` and integer
/// sums. The estimate is compared against the remaining work budget by the
/// caller; it is a check only, never an advance charge.
///
/// The walk also mirrors the three budgets `build_projected` enforces, and
/// aborts (returns `None`) when any of them trips, so the caller skips the
/// pre-charge and the existing machinery refuses with its own kind instead
/// of this walk pre-empting it with the work ceiling: depth past the
/// projection depth limit (the projection refuses with `projection depth`),
/// more node visits than the node budget (`projection node budget`), or more
/// projected text than the bytes budget (`projection bytes`). The depth and
/// bytes caps are private in interop.rs, so their values are repeated here
/// with their source named — if interop.rs ever changes them, update these
/// to match.
///
/// Redaction: the estimate counts what the tree will actually hold, so
/// value-position text uses its redacted length (the hiding marker when it
/// contains a secret literal, its raw length otherwise). That check scans
/// the text against the secrets, charged against a scan budget of the same
/// order as the redaction budget; when the scan budget is spent the raw
/// length is used, which for value text is an over-estimate (redaction only
/// shrinks it), so the fallback stays fail-closed. Labels (field names,
/// binding names, unit names, keys, media types) use their raw length plus
/// one marker of slack each — labels are short, and the slack covers the
/// growth of one secret replacement; a label heavy with secrets can still
/// under-count, and the layer-2 pre-charge and the per-copy charges in
/// `message()` remain the backstop for that case. An interpolation's
/// literals are checked one by one (a secret split across two literals is
/// missed and falls back to the raw over-estimate); whether an interpolation
/// is tainted through an expression part is not modelled — that also falls
/// back to the raw over-estimate. A non-secret expression part is one more
/// known gap: each renders as `"${}"` (3 bytes) in the projected text
/// (`build_projected`, interop.rs), which the estimate does not count —
/// bounded (3 bytes per part), and backstopped by the exact per-copy
/// charges in `message()`. All arithmetic saturates, so no
/// multiplicity can overflow the estimate.
fn projected_tree_estimate(
    module: &InfinityModule,
    root: NodeId,
    secrets: &[String],
    placeholder: &'static str,
) -> Option<usize> {
    // Budgets mirrored from `build_projected` (interop.rs). The node budget
    // is public there; the depth and bytes caps are private, hence repeated.
    const ESTIMATE_DEPTH: usize = 4096; // interop::PROJECTION_DEPTH
    const ESTIMATE_BYTES: usize = 256 << 20; // interop::PROJECTION_BYTES
                                             // Scan budget for the redaction refinement below, in units of
                                             // (text bytes x secret count).
    const ESTIMATE_SCAN: usize = 256 << 20;

    /// The length a value-position string projects to: the marker when it
    /// contains a secret literal, its raw length otherwise. The scan is
    /// charged against `scan`; when the scan budget is spent the raw length
    /// is used (an over-estimate — value text only shrinks under redaction).
    fn refined_value_len(
        text: &str,
        secrets: &[String],
        placeholder: &'static str,
        scan: &mut usize,
    ) -> usize {
        if secrets.is_empty() {
            return text.len();
        }
        let cost = text.len().saturating_mul(secrets.len());
        if cost > *scan {
            return text.len();
        }
        *scan -= cost;
        if secrets
            .iter()
            .any(|secret| !secret.is_empty() && text.contains(secret.as_str()))
        {
            placeholder.len()
        } else {
            text.len()
        }
    }

    let mut total = 0usize;
    let mut visits = 0usize;
    let mut text_bytes = 0usize;
    let mut scan = ESTIMATE_SCAN;
    let mut stack = vec![(root, 0usize)];
    while let Some((id, depth)) = stack.pop() {
        if depth > ESTIMATE_DEPTH {
            return None;
        }
        visits += 1;
        if visits > crate::interop::PROJECTION_NODE_BUDGET {
            return None;
        }
        let Some(node) = module.get(id) else {
            // A dangling reference projects as Null.
            total = total.saturating_add(16);
            continue;
        };
        match node {
            Inode::Null | Inode::Bool(_) | Inode::Int(_) | Inode::Float(_) => {
                total = total.saturating_add(16);
            }
            Inode::Str(text) => {
                let len = refined_value_len(text, secrets, placeholder, &mut scan);
                total = total.saturating_add(8).saturating_add(len);
                text_bytes = text_bytes.saturating_add(len);
                if text_bytes > ESTIMATE_BYTES {
                    return None;
                }
            }
            Inode::Ident(text) => {
                let len = text.len().saturating_add(16);
                total = total.saturating_add(8).saturating_add(len);
                text_bytes = text_bytes.saturating_add(len);
                if text_bytes > ESTIMATE_BYTES {
                    return None;
                }
            }
            Inode::DurationMs(_) => {
                total = total.saturating_add(16);
            }
            Inode::Quantity { value, unit } => {
                let unit_len = if unit.is_builtin() {
                    unit.name().len()
                } else {
                    unit.name().len().saturating_add(16)
                };
                total = total.saturating_add(16).saturating_add(unit_len);
                text_bytes = text_bytes.saturating_add(unit_len);
                if text_bytes > ESTIMATE_BYTES {
                    return None;
                }
                stack.push((*value, depth + 1));
            }
            Inode::Array { elements } => {
                total = total.saturating_add(8);
                for element in elements {
                    total = total.saturating_add(8);
                    stack.push((*element, depth + 1));
                }
            }
            Inode::Table { fields } => {
                total = total.saturating_add(8);
                for (name, child) in fields {
                    total = total
                        .saturating_add(8)
                        .saturating_add(name.len())
                        .saturating_add(16);
                    text_bytes = text_bytes.saturating_add(name.len()).saturating_add(16);
                    if text_bytes > ESTIMATE_BYTES {
                        return None;
                    }
                    stack.push((*child, depth + 1));
                }
            }
            Inode::Secret(_) | Inode::SecretRef { .. } => {
                total = total.saturating_add(8).saturating_add(placeholder.len());
            }
            Inode::Ref(id) => {
                stack.push((*id, depth + 1));
            }
            Inode::Env { name, default } => {
                total = total
                    .saturating_add(8)
                    .saturating_add(name.len())
                    .saturating_add(16);
                text_bytes = text_bytes.saturating_add(name.len()).saturating_add(16);
                if text_bytes > ESTIMATE_BYTES {
                    return None;
                }
                if let Some(default) = default {
                    total = total.saturating_add(8);
                    stack.push((*default, depth + 1));
                }
            }
            Inode::Interpolate { parts } => {
                // The parts' literals are concatenated and then redacted as
                // one value: the projection is the marker when any literal
                // contains a secret, else the concatenated length.
                let mut len = 0usize;
                let mut redacted = false;
                for part in parts {
                    if let crate::ir::InterpPart::Literal(literal) = part {
                        len = len.saturating_add(literal.len());
                        if !redacted && !secrets.is_empty() {
                            let cost = literal.len().saturating_mul(secrets.len());
                            if cost <= scan {
                                scan -= cost;
                                if secrets.iter().any(|secret| {
                                    !secret.is_empty() && literal.contains(secret.as_str())
                                }) {
                                    redacted = true;
                                }
                            }
                        }
                    }
                }
                let len = if redacted { placeholder.len() } else { len };
                total = total.saturating_add(8).saturating_add(len);
                text_bytes = text_bytes.saturating_add(len);
                if text_bytes > ESTIMATE_BYTES {
                    return None;
                }
            }
            Inode::Blob {
                tainted,
                media_type,
                ..
            } => {
                // A tainted blob projects the marker as its media type.
                let media_len = if *tainted {
                    placeholder.len()
                } else {
                    media_type.len().saturating_add(16)
                };
                total = total.saturating_add(80).saturating_add(media_len);
                text_bytes = text_bytes.saturating_add(media_len);
                if text_bytes > ESTIMATE_BYTES {
                    return None;
                }
            }
            Inode::Semantic { inner, .. } => {
                stack.push((*inner, depth + 1));
            }
            // Everything else projects as its kind name (Expr): a fixed
            // allowance covers the longest kind name ("ContentAddressed",
            // 16 bytes). No children are followed, exactly as
            // `build_projected` renders these arms without visiting them.
            _ => {
                total = total.saturating_add(8).saturating_add(16);
            }
        }
    }
    Some(total)
}

/// Whether an opaque payload contains a secret literal, comparing raw bytes.
///
/// The comparison count is charged against one budget for the whole projection:
/// a module with many secrets and many large payloads is refused with
/// `infinity/limit` instead of scanning quadratically.
fn carries_secret(payload: &[u8], secrets: &[Vec<u8>], work: &mut usize) -> Result<bool> {
    for secret in secrets {
        if secret.is_empty() || secret.len() > payload.len() {
            continue;
        }
        // Same accounting as the encoder: one pass plus one compare per
        // candidate position. The worst-case product refused modules `encode`
        // accepted.
        *work = work.saturating_add(payload.len());
        if *work > crate::canonical::MAX_SECRET_SCAN_BYTES {
            return Err(Error::Limit {
                kind: "protobuf secret scan bytes",
                limit: crate::canonical::MAX_SECRET_SCAN_BYTES as u64,
            });
        }
        let first = secret[0];
        let mut at = 0usize;
        while at + secret.len() <= payload.len() {
            if payload[at] == first {
                *work = work.saturating_add(secret.len());
                if *work > crate::canonical::MAX_SECRET_SCAN_BYTES {
                    return Err(Error::Limit {
                        kind: "protobuf secret scan bytes",
                        limit: crate::canonical::MAX_SECRET_SCAN_BYTES as u64,
                    });
                }
                if &payload[at..at + secret.len()] == secret.as_slice() {
                    return Ok(true);
                }
            }
            at += 1;
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// annotation paths (INF-PROTOBUF-01)
// ---------------------------------------------------------------------------

/// Dotted paths for annotation subjects and constraint expressions.
///
/// A path is built from two tables over the *canonical* module: `parents`
/// records, for each node reached by a named edge, its parent and the
/// redacted, escaped field name on that edge; `roots` records the spelling
/// of a path root -- `""` for the module root, the redacted, escaped
/// binding name for a binding target. A node with neither a parent nor a
/// root label has no dotted path (it is reachable only through an array
/// element, a `Ref` or another wrapper, or only as an annotation subject),
/// and its annotation carries no path field.
pub(crate) struct NodePaths {
    parents: Vec<Option<(NodeId, String)>>,
    roots: Vec<Option<String>>,
}

/// Build the [`NodePaths`] tables for `module`.
///
/// The walk follows `Table` / `SchemaTable` fields only -- the edges a
/// dotted path can spell, and exactly the edges
/// [`crate::interop::resolve_path`] follows, so every emitted non-empty
/// path resolves there (the empty path is the root, which `resolve_path`
/// has no spelling for). Root paths win over binding spellings: the root
/// subtree
/// is walked first, and a binding is only a path root for a node the root
/// does not reach. A shared (DAG) node keeps the first path found; the
/// walk order is the module's stored order, so the result is deterministic
/// over the canonical bytes.
///
/// Path segments are redacted with a fresh
/// [`crate::interop::PROJECTION_REDACTION_BUDGET`] -- not the projection's
/// shared redaction budget -- so path work can never starve the value
/// projection's redaction, and a spent path budget only omits paths (the
/// edge is left unparented) instead of refusing a projection that would
/// otherwise succeed.
///
/// The JSON projection reuses these tables (R2-INF-IOP-01), so the two
/// projections agree about an annotation subject's dotted path.
pub(crate) fn node_paths(module: &InfinityModule, secrets: &[String]) -> NodePaths {
    let count = module.node_count();
    let mut paths = NodePaths {
        parents: vec![None; count],
        roots: vec![None; count],
    };
    let mut redaction = crate::interop::PROJECTION_REDACTION_BUDGET;
    // Walk one path root's named subtree, parenting every node the walk
    // reaches first.
    fn walk_from(
        module: &InfinityModule,
        paths: &mut NodePaths,
        start: NodeId,
        secrets: &[String],
        redaction: &mut usize,
    ) {
        let mut stack = vec![start];
        while let Some(id) = stack.pop() {
            let Some(node) = module.get(id) else {
                continue;
            };
            let fields = match node {
                Inode::Table { fields } | Inode::SchemaTable { fields, .. } => fields,
                _ => continue,
            };
            for (name, child) in fields.iter().rev() {
                let at = child.index();
                if at >= paths.parents.len()
                    || paths.parents[at].is_some()
                    || paths.roots[at].is_some()
                {
                    continue;
                }
                let Ok(redacted) = redact_within(name, secrets, redaction) else {
                    continue;
                };
                paths.parents[at] = Some((id, escape_field(&redacted)));
                stack.push(*child);
            }
        }
    }
    if let Some(root) = module.root() {
        if root.index() < count {
            paths.roots[root.index()] = Some(String::new());
            walk_from(module, &mut paths, root, secrets, &mut redaction);
        }
    }
    for (name, id) in module.bindings() {
        let at = id.index();
        if at >= count || paths.parents[at].is_some() || paths.roots[at].is_some() {
            continue;
        }
        let Ok(redacted) = redact_within(name, secrets, &mut redaction) else {
            continue;
        };
        paths.roots[at] = Some(escape_field(&redacted));
        walk_from(module, &mut paths, *id, secrets, &mut redaction);
    }
    paths
}

/// The dotted path of `id`, or `None` when it has none.
///
/// The walk climbs `parents` to a path root and joins the segments. The
/// climb is bounded by the node count: the canonical module is acyclic, so
/// the bound only guards against a caller-built cycle reaching this
/// function.
pub(crate) fn node_path(paths: &NodePaths, id: NodeId) -> Option<String> {
    let mut segments: Vec<&str> = Vec::new();
    let mut current = id;
    let mut base = None;
    for _ in 0..=paths.parents.len() {
        let at = current.index();
        if let Some(label) = paths.roots.get(at).and_then(Option::as_ref) {
            base = Some(label.clone());
            break;
        }
        match paths.parents.get(at).and_then(Option::as_ref) {
            Some((parent, segment)) => {
                segments.push(segment);
                current = *parent;
            }
            None => return None,
        }
    }
    let base = base?;
    segments.reverse();
    if base.is_empty() {
        Some(segments.join("."))
    } else if segments.is_empty() {
        Some(base)
    } else {
        Some(format!("{base}.{}", segments.join(".")))
    }
}

/// Estimated encoded size of a provenance body, from the raw lengths
/// (R2-INF-PB-01 pre-charge estimate for `encode_provenance`).
///
/// One tag byte plus a length varint per field (8 bytes covers both, with
/// margin for the varints), the raw string/bytes lengths, and 16 bytes for
/// the timestamp varint and the per-entry message overhead. The estimate
/// uses pre-redaction lengths: value-position text can only shrink under
/// redaction (a secret whole value becomes the 12-byte marker), so the
/// estimate never under-counts those; a key redacted with `redact_within`
/// can grow when a short secret is replaced by the 12-byte marker, so a
/// key heavy with secrets can under-count — the exact per-copy charges in
/// `message()` remain the backstop for that case. It iterates the same
/// first-entry-per-key set `encode_provenance` emits, so duplicate keys
/// are not double-counted.
fn provenance_estimate(prov: &crate::ir::Provenance) -> usize {
    let mut size = 16usize;
    if let Some(text) = &prov.producer {
        size = size.saturating_add(text.len()).saturating_add(8);
    }
    if let Some(text) = &prov.model {
        size = size.saturating_add(text.len()).saturating_add(8);
    }
    if let Some(text) = &prov.tool {
        size = size.saturating_add(text.len()).saturating_add(8);
    }
    if let Some(parent) = &prov.parent {
        size = size.saturating_add(parent.len()).saturating_add(8);
    }
    for entry in first_entry_per_key(&prov.entries) {
        size = size.saturating_add(entry.key.len()).saturating_add(8);
        size = size
            .saturating_add(match &entry.value {
                ProvValue::Text(text) => text.len().saturating_add(8),
                ProvValue::Int(_) => 16,
                ProvValue::Flag(_) => 8,
                ProvValue::Hash(hash) => hash.len().saturating_add(8),
            })
            .saturating_add(8);
    }
    size
}

/// Estimated encoded size of an annotation body, from the raw lengths
/// (R2-INF-PB-01 pre-charge estimate for `encode_annotation`).
///
/// The node-id varint, the kind text (or the constraint source plus the
/// expr id), and the dotted paths, each with tag/length overhead. The
/// paths are the already-redacted dotted paths `encode_annotation` emits,
/// read through `node_path` (a short transient string, not the body), so
/// the estimate counts exactly what the body carries for them. Kind text
/// uses its raw length: like the provenance estimate, value-position text
/// can only shrink under redaction, and the exact per-copy charges in
/// `message()` remain the backstop.
fn annotation_estimate(annotation: &crate::ir::Annotation, paths: &NodePaths) -> usize {
    let mut size = 16usize;
    match &annotation.kind {
        AnnotationKind::Intent(text) => {
            size = size.saturating_add(text.len()).saturating_add(8);
        }
        AnnotationKind::Constraint { source, expr } => {
            size = size.saturating_add(source.len()).saturating_add(8);
            size = size.saturating_add(16);
            if let Some(path) = node_path(paths, *expr) {
                size = size.saturating_add(path.len()).saturating_add(8);
            }
        }
        AnnotationKind::AiImmutable(_) => {
            size = size.saturating_add(8);
        }
    }
    if let Some(path) = node_path(paths, annotation.node) {
        size = size.saturating_add(path.len()).saturating_add(8);
    }
    size
}

fn encode_annotation(
    annotation: &crate::ir::Annotation,
    paths: &NodePaths,
    secrets: &[String],
    budget: &mut usize,
    work: &mut usize,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    uint(&mut body, 1, annotation.node.index() as u64);
    match &annotation.kind {
        AnnotationKind::Intent(text) => {
            string(&mut body, 2, &redacted_value_within(text, secrets, budget)?)
        }
        AnnotationKind::Constraint { source, expr } => {
            let mut constraint = Vec::new();
            string(
                &mut constraint,
                1,
                &redacted_value_within(source, secrets, budget)?,
            );
            uint(&mut constraint, 2, expr.index() as u64);
            // Additive field 3 (INF-PROTOBUF-01): the expr's dotted path,
            // omitted when the expr has none. Emitted after `expr` so the
            // fields stay in ascending order.
            if let Some(path) = node_path(paths, *expr) {
                string(&mut constraint, 3, &path);
            }
            message(&mut body, 3, &constraint, work)?;
        }
        AnnotationKind::AiImmutable(flag) => boolean(&mut body, 4, *flag),
    }
    // Additive field 5 (INF-PROTOBUF-01): the subject's dotted path, omitted
    // when the subject has none. Emitted after the kind, so the fields stay
    // in ascending order; the empty path is the module root.
    if let Some(path) = node_path(paths, annotation.node) {
        string(&mut body, 5, &path);
    }
    Ok(body)
}

fn encode_provenance(
    prov: &crate::ir::Provenance,
    secrets: &[String],
    budget: &mut usize,
    work: &mut usize,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    // INF-PROTOBUF-02: the three optional strings are omitted when `None`
    // and emitted when `Some`, even when empty. `unwrap_or("")` made `None`
    // and `Some("")` project to identical bytes, which falsified the
    // documented injectivity claim. (`producer: Some("")` never reaches
    // here -- the canonical encoder refuses it -- but `None` still emitted
    // an empty field 1, which the validator's own comment says the encoder
    // must not emit, so all three fields get the same treatment.)
    if let Some(producer) = prov.producer.as_deref() {
        string(
            &mut body,
            1,
            &redacted_value_within(producer, secrets, budget)?,
        );
    }
    uint(&mut body, 2, prov.timestamp_ms);
    if let Some(model) = prov.model.as_deref() {
        string(
            &mut body,
            3,
            &redacted_value_within(model, secrets, budget)?,
        );
    }
    if let Some(tool) = prov.tool.as_deref() {
        string(&mut body, 4, &redacted_value_within(tool, secrets, budget)?);
    }
    if let Some(parent) = &prov.parent {
        bytes(&mut body, 5, parent);
    }
    for entry in first_entry_per_key(&prov.entries) {
        let mut encoded = Vec::new();
        string(
            &mut encoded,
            1,
            &redact_within(&entry.key, secrets, budget)?,
        );
        match &entry.value {
            ProvValue::Text(text) => string(
                &mut encoded,
                2,
                &redacted_value_within(text, secrets, budget)?,
            ),
            ProvValue::Int(number) => sint(&mut encoded, 3, *number),
            ProvValue::Flag(flag) => boolean(&mut encoded, 4, *flag),
            ProvValue::Hash(hash) => bytes(&mut encoded, 5, hash),
        }
        message(&mut body, 6, &encoded, work)?;
    }
    Ok(body)
}
