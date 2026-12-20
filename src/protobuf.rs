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
    secret_table, Projected, SECRET_MARKER,
};
use crate::ir::{AnnotationKind, InfinityModule, Inode, InterpPart, NodeId, ProvValue};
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
/// The estimate passed here is the CUMULATIVE work (round 2, M1): the
/// nested `message()` charges `encode_value` incurs while building the
/// body, plus the outer charge of the body itself — not the final encoded
/// size. A single-field record over a 40 MB string is ~40 MB encoded but
/// ~160 MB of copy work, and only the cumulative figure bounds the
/// transient. The cumulative model is exact (minimal varints, post-
/// redaction lengths), so the refusal can only trigger for a body whose
/// actual work is past the remaining budget; the layer-2 pre-charge on
/// `projected_size` and the per-copy charges remain the backstop for the
/// bounded label-replacement gap documented in `redacted_replace_len`.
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
    // built tree, so any mismatch falls back to those. The estimate is
    // the CUMULATIVE copy work (round 2, M1), not the final encoded size:
    // every nested `message()` copy `encode_value` will make, plus the
    // outer charge — a single-field record over a 40 MB string is ~40 MB
    // encoded and ~160 MB of work. The work budget is whole here (no
    // charge has happened yet), hence the explicit 0.
    {
        // R2-INF-PB-01 round 2, M2: the extension total is independent of
        // every secret, so it is checked FIRST — before any secret view is
        // built. The extension-only shape (tiny root + two 40 MB
        // extensions + a large reachable secret) refused only after the
        // ~80 MB secret table was built. The accumulation matters: no
        // single extension need exceed the ceiling for the total to do so
        // (two 40 MB extensions are 80 MB against a 64 MiB budget). The
        // wire length is exact (the tag varint field plus the payload
        // bytes field). The extension total is also the starting work of
        // the shared early-walk accumulator below (round 3, M1), so the
        // root and binding pre-charges see it; the layer-2 pre-charge
        // stays the backstop for estimate gaps.
        let mut extension_estimate = 0usize;
        for (tag, payload) in module.extensions() {
            extension_estimate =
                extension_estimate.saturating_add(extension_wire_len(*tag, payload.len()));
        }
        precharge_work(extension_estimate, 0)?;
        // R2-INF-PB-01 round 2, M2: the root/binding estimates run over a
        // BORROWED secret view (`borrowed_secrets`), never over a
        // materialised table — a 40 MB reachable secret cost ~80 MB of
        // transient (raw clone + lossy strings) before the walk could
        // refuse anything. The view keeps the exact matching semantics
        // (lossy forms, including for non-UTF-8 literals, which keep their
        // raw bytes borrowed and are matched incrementally, round 3 M2 —
        // no owned lossy copy, no raw table).
        let caller_view = borrowed_secrets(module);
        let caller_placeholder = caller_view.placeholder();
        // R2-INF-PB-01 round 3, M1: the pre-charges share one budget, so
        // they share one accumulator. The extension total is the starting
        // work: a 40 MB root plus a 40 MB extension is ~80 MB against a
        // 64 MiB budget, though neither site alone exceeds it. The root
        // and each binding pre-charge against the work already spoken for
        // and advance the accumulator by the work they pre-charge,
        // exactly as the single shared `work` counter in the loop below
        // accumulates the real charges. The round-2 walk passed a fresh 0
        // at every site, so a root and an extension that each fit alone
        // passed together and the canonicalisation preamble paid their
        // combined transient before the layer-2 loop refused.
        let mut early_work = extension_estimate;
        if let Some(root) = module.root() {
            if let Some(estimate) =
                projected_tree_estimate(module, root, &caller_view, caller_placeholder)
            {
                precharge_work(estimate.cumulative, early_work)?;
                early_work = early_work.saturating_add(estimate.cumulative);
            }
        }
        for (name, id) in module.bindings() {
            if let Some(estimate) =
                projected_tree_estimate(module, *id, &caller_view, caller_placeholder)
            {
                // A binding costs its cumulative work, plus the charge of
                // the encoded value into the binding message, plus the
                // binding message into the output. Round 3, M4: that
                // charge is exact — the name field and the encoded-value
                // field as they sit inside the binding message
                // (`field_len(name.len()) + field_len(estimate.exact)`),
                // not the round-1 `exact + name.len() + 16` allowance,
                // which overcharged the name field by 14 for a 1-byte name
                // (1 + 16 vs `field_len(1)` = 3) while undercharging the
                // value field by 5 (`exact` vs `field_len(exact)`) — a net
                // overcharge of 9, enough to falsely refuse a binding at
                // 64 MiB − 1 of true work.
                // Round 4 (official R3 finding 2, Medium): the name term
                // above charges the ORIGINAL caller-side name, but
                // canonical redaction shrinks a secret-containing name to
                // the marker before anything is encoded — a 30 MB secret
                // root plus a binding named by that secret plus a 40 MB
                // extension pre-charged 70,000,032 > 64 MiB while the
                // actual work is ~40,000,041. Charge the REDACTED name
                // length instead (`redacted_replace_len`, the single-pass
                // label rule the estimate already uses). When its scan
                // budget is spent the result is the max-growth fallback,
                // which would over-charge again, so a spent scan omits
                // the name term instead: omitting only defers a refusal
                // to the exact canonical-layer check below (which runs on
                // the already-redacted name), never a leak. A name with
                // no secret redacts to itself, so the M4 boundary
                // exactness above is unchanged.
                // Round 5 (official R4 finding 2, Medium): the single-pass
                // length above is still not the canonical length — see
                // `canonical_redacted_name_len`. When canonical redaction
                // collapses the whole label to the placeholder (redaction
                // cost above the 64 MiB per-call ceiling) the single pass
                // charges up to the whole name and falsely refuses a legal
                // projection; the helper charges the collapsed length
                // instead.
                let mut scan = ESTIMATE_SCAN;
                let name_charge = match canonical_redacted_name_len(
                    name,
                    &caller_view,
                    caller_placeholder,
                    &mut scan,
                ) {
                    Some(len) => field_len(len),
                    None => 0,
                };
                let binding_work = estimate
                    .cumulative
                    .saturating_add(name_charge)
                    .saturating_add(field_len(estimate.exact));
                precharge_work(binding_work, early_work)?;
                early_work = early_work.saturating_add(binding_work);
            }
        }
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
    // A borrowed view over the canonical secret table, for the estimate
    // walk below (M2: the caller block builds its own borrowed view; the
    // canonical table is already materialised here, so this only borrows
    // it).
    let view = view_of_owned(&secrets);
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
        if let Some(estimate) = projected_tree_estimate(module, root, &view, placeholder) {
            precharge_work(estimate.cumulative, work)?;
            // The estimate's `enc` is the allowance size of the tree
            // `project_node_with` is about to build (it equals
            // `projected_size` of that tree): a tree that cannot fit half
            // the cap is refused here, before the tree is built, with the
            // same kind and limit the layer-2 check below applies to the
            // built tree. When the estimate under-counts (the multi-pass
            // label gap), the layer-2 check remains authoritative.
            if estimate.enc > MAX_PROTOBUF_BYTES / 2 {
                return Err(Error::Limit {
                    kind: "protobuf projection bytes",
                    limit: MAX_PROTOBUF_BYTES as u64,
                });
            }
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
        // R2-INF-PB-01, layer 1: same pre-charge as the root, per binding
        // (round 3, M4: the exact binding charge — see the early walk
        // above — not the round-1 `exact + name.len() + 16` allowance).
        if let Some(estimate) = projected_tree_estimate(module, *id, &view, placeholder) {
            precharge_work(
                estimate
                    .cumulative
                    .saturating_add(field_len(name.len()))
                    .saturating_add(field_len(estimate.exact)),
                work,
            )?;
            // Early half-cap refusal, as for the root above: `enc` is the
            // allowance size of the value `project_node_with` is about to
            // build, and the layer-2 check below applies the same kind and
            // limit to the built tree.
            if estimate.enc > MAX_PROTOBUF_BYTES / 2 {
                return Err(Error::Limit {
                    kind: "protobuf projection bytes",
                    limit: MAX_PROTOBUF_BYTES as u64,
                });
            }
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
        precharge_work(provenance_estimate(prov, &view, placeholder), work)?;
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
        precharge_work(
            annotation_estimate(annotation, &paths, &view, placeholder),
            work,
        )?;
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
        precharge_work(extension_wire_len(*tag, payload.len()), work)?;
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

/// The length of `value` as a minimal protobuf varint, in bytes.
const fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// The wire length of one length-delimited field: one tag byte (every
/// field number here is below 16) plus the length varint plus the payload.
const fn field_len(payload_len: usize) -> usize {
    1usize
        .saturating_add(varint_len(payload_len as u64))
        .saturating_add(payload_len)
}

/// Exact wire length of one extension body: the tag varint field plus the
/// payload bytes field. (R2-INF-PB-01 round 2, M1: the round-1 `+24`
/// allowance is replaced by the exact length, so the early-walk
/// accumulation and the loop pre-charge agree exactly.)
fn extension_wire_len(tag: u64, payload_len: usize) -> usize {
    1usize
        .saturating_add(varint_len(tag))
        .saturating_add(field_len(payload_len))
}

/// Budgets mirrored from `build_projected` (interop.rs). The node budget
/// is public there; the depth and bytes caps are private, hence repeated
/// here with their source named — if interop.rs ever changes them, update
/// these to match.
const ESTIMATE_DEPTH: usize = 4096; // interop::PROJECTION_DEPTH
const ESTIMATE_BYTES: usize = 256 << 20; // interop::PROJECTION_BYTES
/// Scan budget for the redaction refinement below, in units of
/// (text bytes x secret count).
const ESTIMATE_SCAN: usize = 256 << 20;

/// A secret table that borrows instead of cloning (R2-INF-PB-01 round 2,
/// M2; round 3, M2 removes the last owned copy).
///
/// `secret_table` materialises two owned tables at once — the raw bytes
/// (`secret_literals`) and their lossy UTF-8 forms (`secret_texts`) — so a
/// 40 MB reachable secret costs ~80 MB of transient before the early walk
/// can refuse anything. This view walks the same nodes (`Secret` literals
/// directly, `SecretRef` locator subtrees) but keeps only borrowed slices:
/// a `Str`/`Ident`/interpolation-literal text is already valid UTF-8, so
/// its lossy form IS the borrowed text; a `Secret` node's bytes borrow as
/// `&str` when they are valid UTF-8. A non-UTF-8 literal keeps its raw
/// bytes borrowed — round 2 built one owned lossy copy for it, so a 16 MiB
/// secret of `0xff` cost a 48 MiB owned string (every invalid byte becomes
/// the 3-byte replacement character) before the early walk could refuse
/// anything; round 3 matches against the lossy form incrementally instead
/// (see `LossySecret`, `lossy_match_at`, `lossy_contains`,
/// `concat_contains_lossy`), so no complete lossy string is ever
/// constructed and the peak is a few pointers. No raw table is ever built.
///
/// Set semantics are what every consumer uses (containment and marker
/// checks), so the view is sorted and deduplicated exactly like
/// `secret_literals` — by raw bytes for the non-UTF-8 literals, which
/// keeps two raw secrets that share one lossy form as two entries (the
/// scan-cost unit then over-counts by one, fail-closed). The matching
/// semantics are unchanged: a secret that is not valid UTF-8 still matches
/// through its lossy form (the same form `secret_texts` produces), and the
/// byte-level `secret_bytes` surface is untouched — the canonical walk
/// still builds its own tables for `project_node_with`.
/// A non-UTF-8 secret literal with its lossy form precomputed once
/// (R4 High fix for the official R3 finding 1): the lossy length, the
/// longest valid run (the search anchor) and that anchor's byte offset
/// in the lossy form, and the number of U+FFFD characters in the lossy
/// form — all from a single streaming pass over the raw bytes, at view
/// construction. `lossy_contains` used to recompute all three on EVERY
/// call (one raw pass to find the anchor, a second through `lossy_len`
/// when no anchor existed), neither pass charged to `scan`: 60,000
/// one-byte texts against one 16 MiB all-`0xff` secret cost ~1.92
/// trillion raw-byte inspections. The per-call matcher now reads only
/// these fields, so it is O(anchor hits), not O(raw secret length).
/// The lossy form itself stays unmaterialised — the anchor borrows a
/// run of the raw bytes, and the rest is streamed by `lossy_match_at`
/// — so the R2 M2 fix (no owned lossy copy) is preserved.
// `Ord`/`PartialEq` are for the view's sort + dedup: derived order
// compares `raw` first, so the ordering and the duplicates removed are
// exactly the old raw-bytes ones (two raws sharing one lossy form stay
// two entries, as before).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct LossySecret<'m> {
    /// The raw bytes of the non-UTF-8 literal, borrowed, never copied.
    raw: &'m [u8],
    /// Length of the lossy UTF-8 form, without constructing it: every
    /// valid run keeps its length, and every invalid run becomes one
    /// U+FFFD (3 bytes) — exactly `String::from_utf8_lossy`, chunk for
    /// chunk (`<[u8]>::utf8_chunks` yields the same valid/invalid splits).
    lossy_len: usize,
    /// The longest valid run of the lossy form, borrowed from `raw`.
    anchor: &'m [u8],
    /// Byte offset of `anchor` in the lossy form.
    anchor_offset: usize,
    /// Number of U+FFFD characters in the lossy form (one per invalid
    /// run); when `anchor` is empty the whole lossy form is this many
    /// replacement characters.
    fffd_count: usize,
}

impl<'m> LossySecret<'m> {
    /// Precompute the lossy metadata of `raw` in one streaming pass.
    fn new(raw: &'m [u8]) -> Self {
        // Test-only (R4 High regression): count the raw bytes this
        // one-time pass streams, so the regression test can prove
        // repeated containment checks do not reread the secret.
        #[cfg(test)]
        LOSSY_RAW_SCAN_BYTES.fetch_add(raw.len(), std::sync::atomic::Ordering::Relaxed);
        let mut anchor: &[u8] = &[];
        let mut anchor_offset = 0usize;
        let mut offset = 0usize;
        let mut fffd_count = 0usize;
        for chunk in raw.utf8_chunks() {
            let valid = chunk.valid();
            if valid.len() > anchor.len() {
                anchor = valid.as_bytes();
                anchor_offset = offset;
            }
            offset = offset.saturating_add(valid.len());
            if !chunk.invalid().is_empty() {
                offset = offset.saturating_add(3);
                fffd_count = fffd_count.saturating_add(1);
            }
        }
        Self {
            raw,
            lossy_len: offset,
            anchor,
            anchor_offset,
            fffd_count,
        }
    }
}

struct SecretView<'m> {
    /// Lossy text of every secret literal, borrowed where possible.
    texts: Vec<&'m str>,
    /// Precomputed lossy metadata of the non-UTF-8 secret literals only
    /// (empty in the common case), borrowed, never copied (round 4: one
    /// pass per secret, at construction).
    lossy_raw: Vec<LossySecret<'m>>,
}

/// One secret literal as the estimate walk matches it: valid UTF-8 text
/// borrowed as-is, or a non-UTF-8 literal with its lossy metadata
/// precomputed, matched through its lossy form without ever
/// materialising that form (round 3, M2; round 4 precomputation).
enum SecretPattern<'m> {
    Text(&'m str),
    LossyRaw(LossySecret<'m>),
}

impl<'m> SecretPattern<'m> {
    fn is_empty(&self) -> bool {
        match self {
            SecretPattern::Text(text) => text.is_empty(),
            SecretPattern::LossyRaw(secret) => secret.raw.is_empty(),
        }
    }

    /// The length of the secret as it appears in redacted text: the text
    /// itself, or the precomputed length of its lossy form.
    fn redacted_len(&self) -> usize {
        match self {
            SecretPattern::Text(text) => text.len(),
            SecretPattern::LossyRaw(secret) => secret.lossy_len,
        }
    }
}

impl<'m> SecretView<'m> {
    /// Whether the module names any secret at all.
    fn is_empty(&self) -> bool {
        self.texts.is_empty() && self.lossy_raw.is_empty()
    }

    /// Number of distinct secret literals (the scan-cost unit).
    fn len(&self) -> usize {
        self.texts.len() + self.lossy_raw.len()
    }

    /// Every secret literal, as a matchable pattern.
    fn patterns(&self) -> impl Iterator<Item = SecretPattern<'_>> {
        self.texts
            .iter()
            .copied()
            .map(SecretPattern::Text)
            .chain(self.lossy_raw.iter().copied().map(SecretPattern::LossyRaw))
    }

    /// Whether any secret literal occurs in `text` (whole-text
    /// containment, the `redacted_value` rule). Charged against `scan`
    /// (see `lossy_contains`); `None` means the scan budget ran out — the
    /// caller falls back to the raw length (fail-closed).
    fn contains_in(&self, text: &str, scan: &mut usize) -> Option<bool> {
        for secret in &self.texts {
            if !secret.is_empty() && text.contains(secret) {
                return Some(true);
            }
        }
        for secret in &self.lossy_raw {
            match lossy_contains(text, *secret, scan) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => return None,
            }
        }
        Some(false)
    }

    /// The placeholder for this secret set, mirroring
    /// `crate::interop::hiding_placeholder`: the marker unless a secret
    /// is itself a substring of it, in which case inserting the marker
    /// would publish that secret and the replacement is the empty string.
    fn placeholder(&self) -> &'static str {
        if self
            .texts
            .iter()
            .any(|secret| !secret.is_empty() && SECRET_MARKER.contains(secret))
            || self
                .lossy_raw
                .iter()
                .any(|secret| lossy_occurs_in(SECRET_MARKER, *secret))
        {
            ""
        } else {
            SECRET_MARKER
        }
    }
}

/// Build a borrowed secret view over `module` (M2; see [`SecretView`]).
fn borrowed_secrets(module: &InfinityModule) -> SecretView<'_> {
    let count = module.node_count();
    let mut visited = vec![false; count];
    let mut raw: Vec<&[u8]> = Vec::new();
    let mut texts: Vec<&str> = Vec::new();
    let mut stack: Vec<NodeId> = Vec::new();
    for node in module.nodes() {
        match node {
            Inode::Secret(secret) => raw.push(secret.expose()),
            Inode::SecretRef { locator } => stack.push(*locator),
            _ => {}
        }
    }
    while let Some(id) = stack.pop() {
        if id.index() >= count || visited[id.index()] {
            continue;
        }
        visited[id.index()] = true;
        let Some(node) = module.get(id) else {
            continue;
        };
        match node {
            Inode::Str(text) | Inode::Ident(text) => texts.push(text),
            Inode::Interpolate { parts } => {
                for part in parts {
                    if let InterpPart::Literal(text) = part {
                        texts.push(text);
                    }
                }
            }
            _ => {}
        }
        stack.extend(node.children());
    }
    // Raw secret bytes borrow as text when they are valid UTF-8; only a
    // non-UTF-8 literal keeps its raw bytes (borrowed, never copied) for
    // incremental lossy matching (round 3, M2) — its lossy form is the
    // same string `secret_texts` would produce for it, matched without
    // ever being constructed.
    // Round 4: each non-UTF-8 literal precomputes its lossy metadata
    // once, here (`LossySecret::new`) — the per-call matcher never
    // rescans the raw bytes (official R3 finding 1, High).
    let mut lossy_raw = Vec::new();
    for bytes in raw {
        match std::str::from_utf8(bytes) {
            Ok(text) => texts.push(text),
            Err(_) => lossy_raw.push(LossySecret::new(bytes)),
        }
    }
    texts.sort();
    texts.dedup();
    lossy_raw.sort();
    lossy_raw.dedup();
    SecretView { texts, lossy_raw }
}

/// A borrowed view over an already-owned secret table (the canonical
/// walk's `secret_table` result). The table itself is built by the caller;
/// this only borrows it, so the view costs a few pointers.
fn view_of_owned(secrets: &[String]) -> SecretView<'_> {
    let mut texts: Vec<&str> = secrets.iter().map(String::as_str).collect();
    texts.sort();
    texts.dedup();
    SecretView {
        texts,
        lossy_raw: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Incremental lossy matching (round 3, M2): the lossy UTF-8 form of a
// non-UTF-8 secret, matched without ever constructing the form itself.
// Round 4 precomputes each secret's lossy metadata once (`LossySecret`):
// the per-call matcher used to rescan the raw secret for its anchor on
// every call (official R3 finding 1, High).
// ---------------------------------------------------------------------------

/// Test-only count of raw secret bytes streamed by the one-time lossy
/// precomputation (R4 High regression, see
/// `lossy_contains_does_not_rescan_raw_secret`): `LossySecret::new` adds
/// `raw.len()` here once per secret. The test resets this after the view
/// is built, so any increment afterwards is a reread by a repeated
/// containment check.
#[cfg(test)]
static LOSSY_RAW_SCAN_BYTES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Test-only count of anchor searches performed by `lossy_contains`
/// (R5 High regression, see `lossy_contains_charges_anchor_searches`):
/// one per `slice.find` call. The test resets this before its own calls,
/// so the count bounds the searches its own shape performs.
#[cfg(test)]
static LOSSY_ANCHOR_FIND_CALLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Whether `text` (from its first byte) begins with the lossy form of
/// `raw`, compared byte by byte and charged against `scan` per compared
/// byte (`None` when the scan budget runs out mid-comparison). The lossy
/// form is streamed chunk by chunk — never materialised.
fn lossy_match_at(text: &[u8], raw: &[u8], scan: &mut usize) -> Option<bool> {
    let mut at = 0usize;
    for chunk in raw.utf8_chunks() {
        for &byte in chunk.valid().as_bytes() {
            if *scan == 0 {
                return None;
            }
            *scan -= 1;
            if at >= text.len() || text[at] != byte {
                return Some(false);
            }
            at += 1;
        }
        if !chunk.invalid().is_empty() {
            for &byte in "\u{FFFD}".as_bytes() {
                if *scan == 0 {
                    return None;
                }
                *scan -= 1;
                if at >= text.len() || text[at] != byte {
                    return Some(false);
                }
                at += 1;
            }
        }
    }
    Some(true)
}

/// Whether `text` contains `wanted` consecutive U+FFFD characters, in one
/// pass over its bytes. Charged against `scan` per byte consumed; `None`
/// when the scan budget runs out.
fn fffd_run_in(text: &str, wanted: usize, scan: &mut usize) -> Option<bool> {
    if wanted == 0 {
        // An empty lossy form occurs everywhere; unreachable for a
        // non-UTF-8 secret (its lossy form holds at least one U+FFFD).
        return Some(true);
    }
    let bytes = text.as_bytes();
    let mut run = 0usize;
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let step = if bytes[i] == 0xEF && bytes[i + 1] == 0xBF && bytes[i + 2] == 0xBD {
            3
        } else {
            1
        };
        if *scan < step {
            return None;
        }
        *scan -= step;
        if step == 3 {
            run += 1;
            if run >= wanted {
                return Some(true);
            }
        } else {
            run = 0;
        }
        i += step;
    }
    Some(false)
}

/// Whether the lossy form of `secret` occurs in `text`, without constructing
/// it. The longest valid run of the lossy form — precomputed once in
/// `LossySecret` — anchors the search; each `str::find` is charged
/// `slice.len() + anchor.len()` against `scan` before it runs (round 5,
/// official R4 finding 1, High — the searches are one per overlapping
/// anchor hit, so the per-search charge is what bounds the work), each
/// anchor hit is verified with `lossy_match_at`, and the search advances
/// one char boundary past each hit, so an overlapping anchor occurrence
/// is not skipped. A pattern with no valid run at all is a run of U+FFFD:
/// the text is scanned once for that many consecutive replacement
/// characters (`fffd_run_in`). `None` means the scan budget ran out — the
/// caller treats it as unknown and falls back to the raw length
/// (fail-closed).
fn lossy_contains(text: &str, secret: LossySecret<'_>, scan: &mut usize) -> Option<bool> {
    // Round 4: the anchor and its offset are precomputed once per secret
    // (`LossySecret::new`), so this call never rescans the raw bytes —
    // its work is O(anchor hits), not O(raw secret length) (official R3
    // finding 1, High). Round 5 charges each anchor search against
    // `scan` (official R4 finding 1, High): the hit count is unbounded
    // in the text (one search per overlapping hit), so the per-search
    // charge is what bounds the work, not the hit count. The lossy form
    // itself stays unmaterialised.
    if secret.anchor.is_empty() {
        return fffd_run_in(text, secret.fffd_count, scan);
    }
    let anchor_str = std::str::from_utf8(secret.anchor).expect("a valid run is valid UTF-8");
    let text_bytes = text.as_bytes();
    let mut search_from = 0usize;
    while search_from <= text.len() {
        let Some(slice) = text.get(search_from..) else {
            break;
        };
        // Round 5: charge the search itself before running it (official
        // R4 finding 1, High). The loop used to call `slice.find` once
        // per overlapping anchor hit with no charge at all, while each
        // hit's verification (`lossy_match_at`) charged as little as 1
        // byte — a long anchor over a dense text did Θ(A·(N-A))
        // uncharged search work against O(N) charged. A std substring
        // search is linear in the remaining text plus the pattern, so
        // the charge is `slice.len() + anchor.len()`; when the scan
        // cannot pay it the answer is unknown (`None`) and the caller
        // falls back to the raw length, fail-closed.
        let search_cost = slice.len().saturating_add(anchor_str.len());
        if search_cost > *scan {
            return None;
        }
        *scan -= search_cost;
        // Test-only (R5 High regression): count the anchor searches, so
        // the regression test can prove the per-search charge bounds
        // them (see `lossy_contains_charges_anchor_searches`).
        #[cfg(test)]
        LOSSY_ANCHOR_FIND_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(rel) = slice.find(anchor_str) else {
            break;
        };
        let anchor_pos = search_from + rel;
        if anchor_pos >= secret.anchor_offset {
            let pattern_start = anchor_pos - secret.anchor_offset;
            match lossy_match_at(&text_bytes[pattern_start..], secret.raw, scan) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => return None,
            }
        }
        // Advance one char boundary past this anchor occurrence, so an
        // overlapping occurrence is not skipped.
        let mut next = anchor_pos + 1;
        while next <= text.len() && !text.is_char_boundary(next) {
            next += 1;
        }
        search_from = next;
    }
    Some(false)
}

/// Whether the lossy form of `secret` occurs in the short fixed `text` (the
/// secret marker): every start position is tried with `lossy_match_at`,
/// so there is no anchor shortcut to miss an overlapping occurrence. The
/// scan here is unbounded — the text is the 12-byte marker, so the
/// comparison is at most a few hundred bytes.
fn lossy_occurs_in(text: &str, secret: LossySecret<'_>) -> bool {
    let mut scan = usize::MAX;
    let text_bytes = text.as_bytes();
    let len = secret.lossy_len;
    if len == 0 || len > text_bytes.len() {
        return false;
    }
    for start in 0..=(text_bytes.len() - len) {
        if lossy_match_at(&text_bytes[start..], secret.raw, &mut scan) == Some(true) {
            return true;
        }
    }
    false
}

/// The length a value-position string projects to: the marker when it
/// contains a secret literal, its raw length otherwise. The scan is
/// charged against `scan`; when the scan budget is spent the raw length is
/// used (an over-estimate — value text only shrinks under redaction).
fn refined_value_len(
    text: &str,
    view: &SecretView<'_>,
    placeholder: &'static str,
    scan: &mut usize,
) -> usize {
    if view.is_empty() {
        return text.len();
    }
    let cost = text.len().saturating_mul(view.len());
    if cost > *scan {
        return text.len();
    }
    *scan -= cost;
    // An exhausted scan inside the check is also the raw length: the
    // containment is unknown, and the raw length over-estimates either
    // way (value text only shrinks under redaction).
    match view.contains_in(text, scan) {
        Some(true) => placeholder.len(),
        Some(false) | None => text.len(),
    }
}

/// Whether `text` contains a secret literal, charged against `scan` like
/// `refined_value_len`. On a spent scan returns `false`, so the caller uses
/// the raw length — an over-estimate for whole-value redaction (the text
/// only shrinks when it contains a secret).
fn media_contains_secret(text: &str, view: &SecretView<'_>, scan: &mut usize) -> bool {
    if view.is_empty() {
        return false;
    }
    let cost = text.len().saturating_mul(view.len());
    if cost > *scan {
        return false;
    }
    *scan -= cost;
    view.contains_in(text, scan).unwrap_or(false)
}

/// The length of `text` after a single-pass, longest-first secret
/// replacement (the `redact_text` rule for labels: each secret occurrence
/// becomes the placeholder). The comparison work is charged byte by byte
/// against `scan`; when the scan budget is spent the fallback is the
/// maximum growth — every byte replaced — which over-estimates, so the
/// fallback stays fail-closed. A multi-pass recreation (a replacement
/// joining into a new secret, up to 8 passes in `redact_text`) can add a
/// few more markers; the exact per-copy charges in `message()` remain the
/// backstop for that bounded gap, exactly as the round-1 estimate's `+16`
/// label slack was backstopped.
fn redacted_replace_len(
    text: &str,
    view: &SecretView<'_>,
    placeholder: &'static str,
    scan: &mut usize,
) -> usize {
    if view.is_empty() {
        return text.len();
    }
    // Compare `rest` against `secret` byte by byte, charging `scan` per
    // compared byte. `None` means the scan budget ran out.
    fn match_at(rest: &[u8], secret: &[u8], scan: &mut usize) -> Option<bool> {
        if secret.len() > rest.len() {
            return Some(false);
        }
        for (index, byte) in secret.iter().enumerate() {
            if *scan == 0 {
                return None;
            }
            *scan -= 1;
            if rest[index] != *byte {
                return Some(false);
            }
        }
        Some(true)
    }
    // Whether the secret pattern matches `rest` at its first byte: the
    // text itself, or the lossy form of a non-UTF-8 literal, matched
    // incrementally by `lossy_match_at` (round 3, M2).
    fn match_pattern_at(rest: &[u8], secret: &SecretPattern<'_>, scan: &mut usize) -> Option<bool> {
        match secret {
            SecretPattern::Text(text) => match_at(rest, text.as_bytes(), scan),
            SecretPattern::LossyRaw(secret) => lossy_match_at(rest, secret.raw, scan),
        }
    }
    let bytes = text.as_bytes();
    let mut len = 0usize;
    let mut pos = 0usize;
    while pos < bytes.len() {
        let mut best = 0usize;
        for secret in view.patterns() {
            if secret.is_empty() {
                continue;
            }
            match match_pattern_at(&bytes[pos..], &secret, scan) {
                // The match consumes the secret's length as it appears in
                // the text: the text itself, or the lossy form's length.
                Some(true) => best = best.max(secret.redacted_len()),
                Some(false) => {}
                None => {
                    // Scan spent: maximum growth — every remaining byte
                    // replaced by the placeholder.
                    return text
                        .len()
                        .saturating_add(placeholder.len().saturating_mul(text.len()));
                }
            }
        }
        if best > 0 {
            len = len.saturating_add(placeholder.len());
            pos += best;
        } else {
            // Advance one UTF-8 character (never split one).
            let ch_len = text[pos..].chars().next().map_or(1, |c| c.len_utf8());
            len = len.saturating_add(ch_len);
            pos += ch_len;
        }
    }
    len
}

/// The exact length of a binding name after canonical label redaction
/// (`redact_within` / `redact_text`), or `None` when the scan budget
/// cannot prove it — the caller then omits the name term and the exact
/// canonical-layer check below is the backstop (round 5, official R4
/// finding 2, Medium).
///
/// The round-4 charge used the single-pass `redacted_replace_len` result
/// as though it were the canonical length, but canonical redaction
/// differs from the single pass in the over-charge direction in one
/// place: when `redaction_cost` exceeds `MAX_REDACTION_SCAN_BYTES`
/// (64 MiB) the whole label collapses to the placeholder
/// (`canonical::redact_text`), however long the single-pass result is —
/// e.g. a 16,000,000-byte secret-free name with one secret in the table
/// costs 128,000,000 and collapses to the 12-byte marker, while the
/// single pass charges 16,000,000. The collapse applies only when the
/// placeholder is the marker: a tainted marker takes the `redact_within`
/// deletion path (`delete_secrets`), which has no per-call collapse, so
/// a tainted name falls through to the single pass. The cost uses the
/// view's own secret count — the view counts the same deduplicated
/// literals as the canonical secret table (`secret_literals`), so the
/// threshold agrees exactly with the canonical one. The remaining gap
/// runs the other way: a multi-pass recreation can add a few more
/// markers, so the single-pass length can only under-charge — never a
/// false refusal — and the exact per-copy charges in `message()` remain
/// the backstop for that bounded gap, as the round-1 estimate's `+16`
/// label slack was backstopped. (A disambiguation suffix, when two names
/// collapse onto one key, is likewise uncharged here — an under-charge
/// of a few bytes, same direction.)
fn canonical_redacted_name_len(
    name: &str,
    view: &SecretView<'_>,
    placeholder: &'static str,
    scan: &mut usize,
) -> Option<usize> {
    if view.is_empty() {
        return Some(name.len());
    }
    // The canonical per-call collapse (`canonical::redact_text`): the
    // cost is `secrets x max(name, 1) x 8` (`canonical::redaction_cost`).
    // Above 64 MiB the whole label becomes the placeholder, whatever the
    // single pass says — and the decision needs no scanning at all, so it
    // is exact regardless of the scan budget.
    if placeholder == SECRET_MARKER {
        let cost = view
            .len()
            .saturating_mul(name.len().max(1))
            .saturating_mul(8);
        if cost > crate::canonical::MAX_REDACTION_SCAN_BYTES {
            return Some(placeholder.len());
        }
    }
    let single = redacted_replace_len(name, view, placeholder, scan);
    if *scan == 0 {
        // Scan spent: the single-pass result is the max-growth fallback,
        // which would over-charge again — unknown, omit the term.
        return None;
    }
    Some(single)
}

/// The byte at `index` of the concatenation of `segments`, located through
/// the cumulative `starts` offsets (binary search, no allocation).
/// `starts[i]` is the offset of segment `i`.
fn concat_byte(segments: &[&str], starts: &[usize], index: usize) -> u8 {
    let segment = starts.partition_point(|start| *start <= index);
    let segment = segment.saturating_sub(1);
    segments[segment].as_bytes()[index - starts[segment]]
}

/// Whether `secret` occurs in the concatenation of `segments` (the
/// whole-concatenation rule `build_projected` applies to an interpolation's
/// rendered text). `starts[i]` is the offset of segment `i` and `total` is
/// the concatenation's length. `None` means the scan budget ran out before
/// the check completed — the caller then aborts the estimate (round 3,
/// M3), instead of treating the raw length as exact.
///
/// The check is allocation-free and linear (round 3, M3): a secret inside
/// one segment is found by `str::contains`; a secret spanning a boundary
/// is found by one streaming pass over the whole concatenation with a
/// rolling hash (`concat_spanning_contains`), verified byte by byte on
/// every hit, so the result is exact — a hash collision only costs a
/// failed verification, never a wrong answer. The round-2 boundary search
/// tried every split at every boundary and compared up to the whole secret
/// per split — quadratic in the secret length per boundary, which spent
/// the scan budget on long repeated runs (the reviewer sketch: 269,001,000
/// units for a 20.25 MB concatenation) and fell back to the raw length,
/// falsely refusing a legal projection.
fn concat_contains_secret(
    segments: &[&str],
    starts: &[usize],
    total: usize,
    secret: &str,
    scan: &mut usize,
) -> Option<bool> {
    let secret_bytes = secret.as_bytes();
    let m = secret_bytes.len();
    if secret.is_empty() || m > total {
        return Some(false);
    }
    // One pass over the concatenation per secret, charged up front, plus
    // the secret itself (its hash); the verifications below charge per
    // compared byte.
    let cost = total.saturating_add(m);
    if cost > *scan {
        return None;
    }
    *scan -= cost;
    for segment in segments {
        if segment.contains(secret) {
            return Some(true);
        }
    }
    // A secret spanning a boundary is found by the streaming pass below.
    concat_spanning_contains(segments, starts, total, secret_bytes, scan)
}

/// Whether the concatenation of `segments` starting at `start` begins
/// with `secret`, compared byte by byte through `concat_byte` (charged
/// against `scan` per compared byte; `None` when the scan budget runs
/// out). The caller guarantees the secret fits (`start + secret.len() <=
/// total`).
fn verify_concat_at(
    segments: &[&str],
    starts: &[usize],
    start: usize,
    secret: &[u8],
    scan: &mut usize,
) -> Option<bool> {
    for (offset, &byte) in secret.iter().enumerate() {
        if *scan == 0 {
            return None;
        }
        *scan -= 1;
        if concat_byte(segments, starts, start + offset) != byte {
            return Some(false);
        }
    }
    Some(true)
}

/// Whether `secret` occurs in the concatenation of `segments` at a
/// position spanning a segment boundary, by one streaming pass with a
/// rolling hash. `starts[i]` is the offset of segment `i`, `total` the
/// concatenation's length. The caller has already charged the pass and
/// ruled out a within-segment occurrence; every hash hit is verified byte
/// by byte (`verify_concat_at`), so the result is exact. `None` means the
/// scan budget ran out during a verification.
///
/// The hash is a 64-bit polynomial hash, base 257, mod 2^64 (wrapping
/// arithmetic): H(window) = sum b[i] * 257^(m-1-i). Sliding drops the
/// outgoing byte (times 257^(m-1)) and shifts the rest by one power. The
/// outgoing byte is tracked by a second cursor lagging the stream by m
/// bytes — O(1) per slide, no binary search per byte — skipping empty
/// segments, which carry no bytes.
fn concat_spanning_contains(
    segments: &[&str],
    starts: &[usize],
    total: usize,
    secret: &[u8],
    scan: &mut usize,
) -> Option<bool> {
    let m = secret.len();
    const BASE: u64 = 257;
    let mut pow = 1u64; // 257^(m-1)
    for _ in 1..m {
        pow = pow.wrapping_mul(BASE);
    }
    let mut target = 0u64;
    for &byte in secret {
        target = target.wrapping_mul(BASE).wrapping_add(u64::from(byte));
    }
    // Lagging cursor: the byte at the window's start, m bytes behind the
    // stream. Empty segments are skipped on entry and after each advance.
    let mut out_seg = 0usize;
    let mut out_idx = 0usize;
    while out_seg < segments.len() && segments[out_seg].is_empty() {
        out_seg += 1;
    }
    let mut hash = 0u64;
    let mut seen = 0usize; // bytes streamed so far
    for segment in segments {
        for &byte in segment.as_bytes() {
            if seen < m {
                hash = hash.wrapping_mul(BASE).wrapping_add(u64::from(byte));
            } else {
                let out = segments[out_seg].as_bytes()[out_idx];
                hash = hash
                    .wrapping_sub(u64::from(out).wrapping_mul(pow))
                    .wrapping_mul(BASE)
                    .wrapping_add(u64::from(byte));
                out_idx += 1;
                while out_seg < segments.len() && out_idx >= segments[out_seg].len() {
                    out_seg += 1;
                    out_idx = 0;
                }
            }
            seen += 1;
            if seen >= m && hash == target {
                let window_start = seen - m;
                // The window fits by construction (`seen <= total`, so
                // `window_start + m <= total`).
                match verify_concat_at(segments, starts, window_start, secret, scan) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => return None,
                }
            }
        }
    }
    debug_assert_eq!(seen, total, "the stream must cover the concatenation");
    Some(false)
}

/// Whether the lossy form of `secret` occurs in the concatenation of
/// `segments` (the whole-concatenation rule, round 3 M2). `None` means the
/// scan budget ran out — the caller aborts the estimate (round 3, M3).
/// Within one segment the check is `lossy_contains`; a secret spanning a
/// boundary is found by trying every start that straddles a boundary with
/// `lossy_match_at_concat` (the lossy form is streamed, never built).
fn concat_contains_lossy(
    segments: &[&str],
    starts: &[usize],
    total: usize,
    secret: LossySecret<'_>,
    scan: &mut usize,
) -> Option<bool> {
    let len = secret.lossy_len;
    if len == 0 || len > total {
        return Some(false);
    }
    for segment in segments {
        match lossy_contains(segment, secret, scan) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => return None,
        }
    }
    for boundary in 1..segments.len() {
        let at = starts[boundary];
        // A spanning occurrence starts after `at - len` and at or before
        // `at`, and must fit inside the concatenation.
        let first = at.saturating_sub(len - 1);
        let last = at.saturating_sub(1).min(total.saturating_sub(len));
        for start in first..=last {
            match lossy_match_at_concat(segments, starts, start, secret.raw, scan) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => return None,
            }
        }
    }
    Some(false)
}

/// Whether the concatenation of `segments` starting at `start` begins
/// with the lossy form of `raw`, compared byte by byte through
/// `concat_byte` (charged against `scan` per compared byte; `None` when
/// the scan budget runs out). The lossy form is streamed chunk by chunk,
/// never built. The caller guarantees the lossy form fits
/// (`start + secret.lossy_len <= total`).
fn lossy_match_at_concat(
    segments: &[&str],
    starts: &[usize],
    start: usize,
    raw: &[u8],
    scan: &mut usize,
) -> Option<bool> {
    let mut at = start;
    for chunk in raw.utf8_chunks() {
        for &byte in chunk.valid().as_bytes() {
            if *scan == 0 {
                return None;
            }
            *scan -= 1;
            if concat_byte(segments, starts, at) != byte {
                return Some(false);
            }
            at += 1;
        }
        if !chunk.invalid().is_empty() {
            for &byte in "\u{FFFD}".as_bytes() {
                if *scan == 0 {
                    return None;
                }
                *scan -= 1;
                if concat_byte(segments, starts, at) != byte {
                    return Some(false);
                }
                at += 1;
            }
        }
    }
    Some(true)
}

/// Mirror of `crate::interop::resolves_to_secret` for the estimate walk
/// (M3): whether the value at `id` resolves to a secret, following the
/// same wrapper arms in the same order. `None` means the shared node
/// budget ran out — the real walk would refuse with `projection node
/// budget`, so the estimate aborts and lets the real machinery refuse. A
/// depth past the projection limit is treated as secret (fail-closed),
/// exactly as the original. Taint short-circuits: once any part is
/// tainted the interpolation is the marker regardless of later parts, so
/// later parts are not resolved — the outcome is identical, and budget
/// exhaustion in a later part surfaces in the real walk instead.
fn estimate_resolves_to_secret(
    module: &InfinityModule,
    id: NodeId,
    visits: &mut usize,
) -> Option<bool> {
    let mut stack = vec![(id, 0usize)];
    while let Some((id, depth)) = stack.pop() {
        *visits = visits.saturating_add(1);
        if *visits > crate::interop::PROJECTION_NODE_BUDGET {
            return None;
        }
        if depth > ESTIMATE_DEPTH {
            return Some(true);
        }
        match module.get(id) {
            Some(Inode::Secret(_)) | Some(Inode::SecretRef { .. }) => return Some(true),
            Some(Inode::Ref(inner) | Inode::Semantic { inner, .. }) => {
                stack.push((*inner, depth + 1));
            }
            Some(Inode::Quantity { value, .. }) => {
                stack.push((*value, depth + 1));
            }
            Some(Inode::Unary { expr, .. }) => stack.push((*expr, depth + 1)),
            Some(Inode::Binary { lhs, rhs, .. }) => {
                stack.push((*rhs, depth + 1));
                stack.push((*lhs, depth + 1));
            }
            Some(Inode::Constrained { target, .. }) => {
                stack.push((*target, depth + 1));
            }
            Some(Inode::Patch(crate::ir::PatchOp::Set { value, .. })) => {
                stack.push((*value, depth + 1));
            }
            Some(Inode::ContentAddressed { data, .. }) => {
                stack.push((*data, depth + 1));
            }
            Some(Inode::Env {
                default: Some(fallback),
                ..
            }) => stack.push((*fallback, depth + 1)),
            Some(Inode::Interpolate { parts }) => {
                for part in parts.iter().rev() {
                    if let InterpPart::Expr(inner) = part {
                        stack.push((*inner, depth + 1));
                    }
                }
            }
            Some(node) if node.is_secret() => return Some(true),
            Some(_) | None => {}
        }
    }
    Some(false)
}

/// The estimated size and work of one projected value (R2-INF-PB-01 round
/// 2, M1).
///
/// * `enc` — the allowance size of the value's encoding, in the same
///   convention as [`projected_size`] (8 bytes of tag/length allowance per
///   node). It equals `projected_size` of the tree `build_projected`
///   actually builds, so layer 1 and layer 2 agree on the final size. The
///   canonical walk also uses it for the early half-cap bytes refusal
///   (see the call sites in `to_protobuf`).
/// * `exact` — the exact wire length of the value's encoding (minimal
///   varints, no allowance). This is what `message()` charges when the
///   value is copied into its parent.
/// * `cumulative` — the exact additional copy work encoding this value as
///   a root costs: the internal `message()` charges of `encode_value`
///   plus the one outer charge of the encoded value itself. This is the
///   quantity the work ceiling bounds, and the one the round-1 estimate
///   mistook for `enc`.
struct TreeEstimate {
    enc: usize,
    exact: usize,
    cumulative: usize,
}

/// Per-node result of the estimate walk: the allowance size, the exact
/// wire size, and the internal copy work of `encode_value` for the
/// subtree (excluding the outer charge, which the caller adds).
struct EstVal {
    enc: usize,
    exact: usize,
    work: usize,
}

/// Estimated size and work of the value rooted at `id`, by walking the
/// canonical module DAG without building the projected tree (R2-INF-PB-01,
/// layer 1).
///
/// Layer 2 (`precharge_work` on `projected_size`, in `to_protobuf`) bounds
/// the body built *from* the tree, but the tree itself is the first big
/// allocation: `project_node_with` expands the DAG into a tree with one copy
/// per reference, so a refused projection's tree can itself be ~120 MB (one
/// 40 MB string shared by 3 fields). This walk estimates that tree's size
/// and work before it is built, so the refusal can fire before either
/// allocation.
///
/// The walk mirrors `build_projected` (interop.rs) arm for arm — the same
/// edges followed, the same per-arm allowances as `projected_size` for
/// `enc` — but it allocates nothing: an explicit frame stack and integer
/// sums. The estimate is compared against the remaining work budget by the
/// caller; it is a check only, never an advance charge.
///
/// The walk also mirrors the three budgets `build_projected` enforces, and
/// aborts (returns `None`) when any of them trips, so the caller skips the
/// pre-charge and the existing machinery refuses with its own kind instead
/// of this walk pre-empting it with the work ceiling: depth at the
/// projection depth limit (see below), more node visits than the node
/// budget (`projection node budget`), or more projected text than the bytes
/// budget (`projection bytes`).
///
/// The depth abort is at the limit itself, not past it: the codec counts
/// nodes from 1 while the projection counts edges from 0, so a node at
/// projection depth 4096 sits at codec depth 4097 and `encode` in the
/// preamble refuses the module with `infinity/depth` before the projection
/// ceiling is ever reached (`past_ceiling_tables_are_refused_by_the_codec_first`).
/// A cumulative pre-charge must never pre-empt that refusal with a
/// work-bytes refusal — a 4096-deep single-field chain has ~226 MB of
/// cumulative work, so the early walk would refuse it with work bytes if
/// it completed. A legal module never reaches depth 4096 (its deepest node
/// sits at projection depth 4095, codec depth 4096), so the abort weakens
/// nothing: it only declines to pre-charge modules the codec refuses
/// first.
///
/// Cumulative work (round 2, M1): the returned `cumulative` is the exact
/// additional copy work encoding the value as a root costs — every nested
/// `message()` charge `encode_value` incurs while building the body, plus
/// the one outer charge of the encoded value itself. The round-1 estimate
/// returned the final encoded size, but the ceiling charges every nested
/// copy, so a single-field record over a 40 MB string is ~40 MB encoded
/// and ~160 MB of work, and only the cumulative figure bounds the
/// transient. The model is EXACT, not allowance-based: `exact` uses
/// minimal varints and the real field structure of `encode_value`, so a
/// legal projection whose cumulative work is under the ceiling is never
/// newly refused — an allowance model would falsely refuse a 1500-deep
/// single-field chain (~27 MB of work, ~81 MB of allowances) and a
/// 40 MB single string (~40 MB of work, ~80 MB of allowances).
///
/// Redaction: the estimate counts what the tree will actually hold, so
/// value-position text uses its redacted length (the hiding marker when it
/// contains a secret literal, its raw length otherwise) and labels use
/// their single-pass replacement length (`redacted_replace_len`). That
/// check scans the text against the borrowed secret view, charged against
/// a scan budget of the same order as the redaction budget; when the scan
/// budget is spent the raw length is used, which for value text is an
/// over-estimate (redaction only shrinks it), so the fallback stays
/// fail-closed. The `text_bytes` accounting is deliberately unchanged from
/// round 1 (labels charged raw plus 16) — the projection-byte budget's
/// encoding slack is the filed LOW (registry row 1582), not fixed here;
/// only the SIZE accounting uses exact post-redaction lengths.
///
/// Interpolations (round 2, M3; round 3, M3): every expression part is
/// resolved for secret taint the way `build_projected` does — a tainted
/// interpolation projects to the placeholder alone, and the estimate counts
/// exactly the placeholder, skipping the literal text; an untainted
/// interpolation is matched as one concatenated value, so a secret split
/// across adjacent literal parts still collapses the whole interpolation
/// to the marker. A non-secret expression part renders as `"${}"` (3 bytes)
/// and is counted exactly, closing the round-1 gap rather than documenting
/// it. The concatenation match is linear (one streaming pass with a
/// rolling hash, round 3); if the scan budget is nevertheless spent, the
/// estimate aborts (returns `None`) instead of treating the raw length as
/// exact — the raw-length fallback falsely refused legal projections
/// whose interpolation redacts to the marker.
///
/// Blobs (round 2, M4): a tainted blob projects the marker as its media
/// type, and so does an untainted blob whose media type contains a secret
/// — canonical redaction replaces the whole media type with the marker,
/// so the estimate counts the placeholder, not the raw 30 MB.
///
/// All arithmetic saturates, so no multiplicity can overflow the estimate.
fn projected_tree_estimate(
    module: &InfinityModule,
    root: NodeId,
    view: &SecretView<'_>,
    placeholder: &'static str,
) -> Option<TreeEstimate> {
    enum Frame {
        Visit(NodeId, usize),
        CombineQuantity { unit: usize },
        CombineArray { count: usize },
        CombineRecord { keys: Vec<usize> },
        CombineEnv { name: usize, has_default: bool },
    }

    let mut text_bytes = 0usize;
    let mut visits = 0usize;
    let mut scan = ESTIMATE_SCAN;
    let mut stack = vec![Frame::Visit(root, 0)];
    let mut done: Vec<EstVal> = Vec::new();
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Visit(id, depth) => {
                // Abort at the depth limit itself, not past it: a node at
                // projection depth 4096 is at codec depth 4097, and the
                // preamble's `encode` refuses it with `infinity/depth` —
                // the early walk must not pre-empt that with work bytes
                // (see the fn doc).
                if depth >= ESTIMATE_DEPTH {
                    return None;
                }
                visits += 1;
                if visits > crate::interop::PROJECTION_NODE_BUDGET {
                    return None;
                }
                let Some(node) = module.get(id) else {
                    // A dangling reference projects as Null.
                    done.push(EstVal {
                        enc: 16,
                        exact: field_len(0),
                        work: 0,
                    });
                    continue;
                };
                match node {
                    Inode::Null => done.push(EstVal {
                        enc: 16,
                        exact: field_len(0),
                        work: 0,
                    }),
                    Inode::Bool(_) => done.push(EstVal {
                        enc: 16,
                        exact: 2,
                        work: 0,
                    }),
                    Inode::Int(number) => {
                        let zigzag = ((*number << 1) ^ (*number >> 63)) as u64;
                        done.push(EstVal {
                            enc: 16,
                            exact: 1 + varint_len(zigzag),
                            work: 0,
                        });
                    }
                    Inode::Float(_) => done.push(EstVal {
                        enc: 16,
                        exact: 9,
                        work: 0,
                    }),
                    Inode::Str(text) => {
                        let len = refined_value_len(text, view, placeholder, &mut scan);
                        text_bytes = text_bytes.saturating_add(len);
                        if text_bytes > ESTIMATE_BYTES {
                            return None;
                        }
                        done.push(EstVal {
                            enc: 8usize.saturating_add(len),
                            exact: field_len(len),
                            work: 0,
                        });
                    }
                    Inode::Ident(text) => {
                        let len = redacted_replace_len(text, view, placeholder, &mut scan);
                        // text_bytes keeps the round-1 accounting exactly
                        // (raw plus 16); only the size uses the exact
                        // post-redaction length (see the fn doc).
                        text_bytes = text_bytes.saturating_add(text.len()).saturating_add(16);
                        if text_bytes > ESTIMATE_BYTES {
                            return None;
                        }
                        done.push(EstVal {
                            enc: 8usize.saturating_add(len),
                            exact: field_len(len),
                            work: 0,
                        });
                    }
                    Inode::DurationMs(ms) => {
                        let body = 1usize.saturating_add(varint_len(*ms));
                        done.push(EstVal {
                            enc: 16,
                            exact: field_len(body),
                            work: body,
                        });
                    }
                    Inode::Quantity { value, unit } => {
                        let name = unit.name();
                        let unit_len = if unit.is_builtin() {
                            name.len()
                        } else {
                            redacted_replace_len(name, view, placeholder, &mut scan)
                        };
                        // text_bytes keeps the round-1 accounting exactly.
                        let unit_text = if unit.is_builtin() {
                            name.len()
                        } else {
                            name.len().saturating_add(16)
                        };
                        text_bytes = text_bytes.saturating_add(unit_text);
                        if text_bytes > ESTIMATE_BYTES {
                            return None;
                        }
                        stack.push(Frame::CombineQuantity { unit: unit_len });
                        stack.push(Frame::Visit(*value, depth + 1));
                    }
                    Inode::Array { elements } => {
                        let count = elements.len();
                        stack.push(Frame::CombineArray { count });
                        for element in elements.iter().rev() {
                            stack.push(Frame::Visit(*element, depth + 1));
                        }
                    }
                    Inode::Table { fields } => {
                        let mut keys = Vec::with_capacity(fields.len());
                        for (name, _) in fields {
                            // text_bytes keeps the round-1 accounting
                            // exactly (raw plus 16 per key).
                            text_bytes = text_bytes.saturating_add(name.len()).saturating_add(16);
                            if text_bytes > ESTIMATE_BYTES {
                                return None;
                            }
                            keys.push(redacted_replace_len(name, view, placeholder, &mut scan));
                        }
                        stack.push(Frame::CombineRecord { keys });
                        for (_, child) in fields.iter().rev() {
                            stack.push(Frame::Visit(*child, depth + 1));
                        }
                    }
                    Inode::Secret(_) | Inode::SecretRef { .. } => done.push(EstVal {
                        enc: 8usize.saturating_add(placeholder.len()),
                        exact: field_len(placeholder.len()),
                        work: 0,
                    }),
                    Inode::Ref(id) => {
                        stack.push(Frame::Visit(*id, depth + 1));
                    }
                    Inode::Env { name, default } => {
                        let name_len = redacted_replace_len(name, view, placeholder, &mut scan);
                        // text_bytes keeps the round-1 accounting exactly.
                        text_bytes = text_bytes.saturating_add(name.len()).saturating_add(16);
                        if text_bytes > ESTIMATE_BYTES {
                            return None;
                        }
                        stack.push(Frame::CombineEnv {
                            name: name_len,
                            has_default: default.is_some(),
                        });
                        if let Some(default) = default {
                            stack.push(Frame::Visit(*default, depth + 1));
                        }
                    }
                    Inode::Interpolate { parts } => {
                        // Resolve every expression part for secret taint,
                        // exactly as `build_projected` does: a tainted
                        // interpolation projects to the placeholder alone.
                        let mut segments: Vec<&str> = Vec::with_capacity(parts.len());
                        let mut tainted = false;
                        for part in parts {
                            match part {
                                InterpPart::Literal(literal) => segments.push(literal),
                                InterpPart::Expr(id) => {
                                    match estimate_resolves_to_secret(module, *id, &mut visits) {
                                        Some(true) => {
                                            tainted = true;
                                            break;
                                        }
                                        Some(false) => segments.push("${}"),
                                        None => return None,
                                    }
                                }
                            }
                        }
                        let len = if tainted {
                            placeholder.len()
                        } else {
                            // Whole-concatenation secret matching: the
                            // rendered text is the literals plus "${}" per
                            // non-secret expression part, redacted as one
                            // value — a secret split across parts still
                            // collapses the whole interpolation to the
                            // marker.
                            let mut starts = Vec::with_capacity(segments.len());
                            let mut total = 0usize;
                            for segment in &segments {
                                starts.push(total);
                                total = total.saturating_add(segment.len());
                            }
                            let mut contained = false;
                            for secret in view.patterns() {
                                if secret.is_empty() {
                                    continue;
                                }
                                // A non-UTF-8 secret is matched through its
                                // lossy form, incrementally (round 3, M2).
                                let found = match secret {
                                    SecretPattern::Text(text) => concat_contains_secret(
                                        &segments, &starts, total, text, &mut scan,
                                    ),
                                    SecretPattern::LossyRaw(secret) => concat_contains_lossy(
                                        &segments, &starts, total, secret, &mut scan,
                                    ),
                                };
                                match found {
                                    Some(true) => {
                                        contained = true;
                                        break;
                                    }
                                    Some(false) => {}
                                    // Round 3, M3: scan exhaustion aborts
                                    // the estimate instead of falling back
                                    // to the raw length as though exact —
                                    // the fallback falsely refused legal
                                    // projections whose interpolation
                                    // redacts to the marker (the reviewer
                                    // sketch: 269,001,000 scan units spent
                                    // on a 20.25 MB concatenation, so the
                                    // estimate said 20.25 MB instead of the
                                    // 12-byte marker). The caller skips the
                                    // pre-charge and the real machinery
                                    // decides, as for the depth/node-budget
                                    // aborts above.
                                    None => return None,
                                }
                            }
                            if contained {
                                placeholder.len()
                            } else {
                                total
                            }
                        };
                        text_bytes = text_bytes.saturating_add(len);
                        if text_bytes > ESTIMATE_BYTES {
                            return None;
                        }
                        done.push(EstVal {
                            enc: 8usize.saturating_add(len),
                            exact: field_len(len),
                            work: 0,
                        });
                    }
                    Inode::Blob {
                        size,
                        media_type,
                        tainted,
                        ..
                    } => {
                        // A tainted blob projects the marker as its media
                        // type; an untainted one whose media type contains
                        // a secret does too — canonical redaction replaces
                        // the whole media type with the marker, so the
                        // estimate counts the placeholder, not the raw
                        // 30 MB.
                        let media_len =
                            if *tainted || media_contains_secret(media_type, view, &mut scan) {
                                placeholder.len()
                            } else {
                                redacted_replace_len(media_type, view, placeholder, &mut scan)
                            };
                        // text_bytes keeps the round-1 accounting exactly.
                        let media_text = if *tainted {
                            placeholder.len()
                        } else {
                            media_type.len().saturating_add(16)
                        };
                        text_bytes = text_bytes.saturating_add(media_text);
                        if text_bytes > ESTIMATE_BYTES {
                            return None;
                        }
                        let body = field_len(32)
                            .saturating_add(1usize.saturating_add(varint_len(*size)))
                            .saturating_add(field_len(media_len))
                            .saturating_add(2);
                        done.push(EstVal {
                            enc: 80usize.saturating_add(media_len),
                            exact: field_len(body),
                            work: body,
                        });
                    }
                    Inode::Semantic { inner, .. } => {
                        stack.push(Frame::Visit(*inner, depth + 1));
                    }
                    // Everything else projects as its kind name (Expr): the
                    // exact kind length, so `enc` matches `projected_size`
                    // exactly (the round-1 16-byte allowance over-counted
                    // short kind names). No children are followed, exactly
                    // as `build_projected` renders these arms without
                    // visiting them.
                    _ => {
                        let kind = crate::view::node_kind_name(node.kind_code());
                        let body = field_len(kind.len());
                        done.push(EstVal {
                            enc: 8usize.saturating_add(kind.len()),
                            exact: field_len(body),
                            work: body,
                        });
                    }
                }
            }
            Frame::CombineQuantity { unit } => {
                let child = done
                    .pop()
                    .expect("a Quantity combine always has one child encoding");
                let body = field_len(child.exact).saturating_add(field_len(unit));
                done.push(EstVal {
                    enc: 16usize.saturating_add(unit).saturating_add(child.enc),
                    exact: field_len(body),
                    work: child.work.saturating_add(child.exact).saturating_add(body),
                });
            }
            Frame::CombineArray { count } => {
                let mut children = Vec::with_capacity(count);
                for _ in 0..count {
                    children.push(
                        done.pop()
                            .expect("an Array combine always has one encoding per element"),
                    );
                }
                children.reverse();
                let mut enc = 8usize;
                let mut body = 0usize;
                let mut work = 0usize;
                for child in &children {
                    enc = enc.saturating_add(8).saturating_add(child.enc);
                    body = body.saturating_add(field_len(child.exact));
                    work = work.saturating_add(child.work).saturating_add(child.exact);
                }
                work = work.saturating_add(body);
                done.push(EstVal {
                    enc,
                    exact: field_len(body),
                    work,
                });
            }
            Frame::CombineRecord { keys } => {
                let count = keys.len();
                let mut children = Vec::with_capacity(count);
                for _ in 0..count {
                    children.push(
                        done.pop()
                            .expect("a Record combine always has one encoding per field"),
                    );
                }
                children.reverse();
                let mut enc = 8usize;
                let mut body = 0usize;
                let mut work = 0usize;
                for (key_len, child) in keys.into_iter().zip(children) {
                    let field_buf = field_len(key_len).saturating_add(field_len(child.exact));
                    enc = enc
                        .saturating_add(8)
                        .saturating_add(key_len)
                        .saturating_add(child.enc);
                    body = body.saturating_add(field_len(field_buf));
                    work = work
                        .saturating_add(child.work)
                        .saturating_add(child.exact)
                        .saturating_add(field_buf);
                }
                work = work.saturating_add(body);
                done.push(EstVal {
                    enc,
                    exact: field_len(body),
                    work,
                });
            }
            Frame::CombineEnv { name, has_default } => {
                let mut body = field_len(name);
                let mut enc = 8usize.saturating_add(name);
                let mut work = 0usize;
                if has_default {
                    let child = done
                        .pop()
                        .expect("an Env combine with a default always has one child encoding");
                    body = body.saturating_add(field_len(child.exact));
                    enc = enc.saturating_add(8).saturating_add(child.enc);
                    work = work.saturating_add(child.work).saturating_add(child.exact);
                }
                work = work.saturating_add(body);
                done.push(EstVal {
                    enc,
                    exact: field_len(body),
                    work,
                });
            }
        }
    }
    let root_val = done.pop()?;
    if !done.is_empty() {
        // The walk is balanced by construction (one result per visited
        // node, consumed by its combine); a leftover means a bug, not a
        // shape to refuse silently — but there is no error channel here
        // (the caller treats None as "skip the pre-charge"), and the
        // layer-2 pre-charge remains the backstop.
        return None;
    }
    Some(TreeEstimate {
        enc: root_val.enc,
        exact: root_val.exact,
        cumulative: root_val.work.saturating_add(root_val.exact),
    })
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
/// Cumulative copy work of a provenance body (R2-INF-PB-01 round 2, M1):
/// each entry is charged once by its nested `message()` inside
/// `encode_provenance` and the whole body once more by the outer
/// `message()` in `to_protobuf`. Lengths are post-redaction
/// (`refined_value_len` for value text, `redacted_replace_len` for keys),
/// so the estimate is exact up to the label-replacement gap documented in
/// `redacted_replace_len`.
fn provenance_estimate(
    prov: &crate::ir::Provenance,
    view: &SecretView<'_>,
    placeholder: &'static str,
) -> usize {
    let mut scan = ESTIMATE_SCAN;
    let mut body = 0usize;
    let mut nested = 0usize;
    if let Some(text) = &prov.producer {
        body = body.saturating_add(field_len(refined_value_len(
            text,
            view,
            placeholder,
            &mut scan,
        )));
    }
    body = body.saturating_add(1usize.saturating_add(varint_len(prov.timestamp_ms)));
    if let Some(text) = &prov.model {
        body = body.saturating_add(field_len(refined_value_len(
            text,
            view,
            placeholder,
            &mut scan,
        )));
    }
    if let Some(text) = &prov.tool {
        body = body.saturating_add(field_len(refined_value_len(
            text,
            view,
            placeholder,
            &mut scan,
        )));
    }
    if let Some(parent) = &prov.parent {
        body = body.saturating_add(field_len(parent.len()));
    }
    for entry in first_entry_per_key(&prov.entries) {
        let key_len = redacted_replace_len(&entry.key, view, placeholder, &mut scan);
        let value_len = match &entry.value {
            ProvValue::Text(text) => {
                field_len(refined_value_len(text, view, placeholder, &mut scan))
            }
            ProvValue::Int(number) => {
                1usize.saturating_add(varint_len(((*number << 1) ^ (*number >> 63)) as u64))
            }
            ProvValue::Flag(_) => 2,
            ProvValue::Hash(hash) => field_len(hash.len()),
        };
        let entry_len = field_len(key_len).saturating_add(value_len);
        nested = nested.saturating_add(entry_len);
        body = body.saturating_add(field_len(entry_len));
    }
    nested.saturating_add(body)
}

/// Cumulative copy work of an annotation body (R2-INF-PB-01 round 2, M1):
/// a constraint body is charged once by its nested `message()` inside
/// `encode_annotation` and the whole body once more by the outer
/// `message()` in `to_protobuf`. The dotted paths are the already-redacted
/// paths `encode_annotation` emits, so their lengths are exact; kind text
/// uses its redacted length (`refined_value_len`).
fn annotation_estimate(
    annotation: &crate::ir::Annotation,
    paths: &NodePaths,
    view: &SecretView<'_>,
    placeholder: &'static str,
) -> usize {
    let mut scan = ESTIMATE_SCAN;
    let mut body = 1usize.saturating_add(varint_len(annotation.node.index() as u64));
    let mut nested = 0usize;
    match &annotation.kind {
        AnnotationKind::Intent(text) => {
            body = body.saturating_add(field_len(refined_value_len(
                text,
                view,
                placeholder,
                &mut scan,
            )));
        }
        AnnotationKind::Constraint { source, expr } => {
            let mut constraint = field_len(refined_value_len(source, view, placeholder, &mut scan));
            constraint = constraint
                .saturating_add(1)
                .saturating_add(varint_len(expr.index() as u64));
            if let Some(path) = node_path(paths, *expr) {
                constraint = constraint.saturating_add(field_len(path.len()));
            }
            nested = nested.saturating_add(constraint);
            body = body.saturating_add(field_len(constraint));
        }
        AnnotationKind::AiImmutable(_) => {
            body = body.saturating_add(2);
        }
    }
    if let Some(path) = node_path(paths, annotation.node) {
        body = body.saturating_add(field_len(path.len()));
    }
    nested.saturating_add(body)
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

#[cfg(test)]
mod pb01_r2_estimate_probes {
    // Unit probes for the R2 rework, written against the cumulative API
    // (`projected_tree_estimate` returns `Option<TreeEstimate>`). The
    // estimate gaps these pin are not observable behaviourally at any
    // feasible sharing count — a 40 MB literal trips the preamble's
    // redaction-scan budget before the estimate matters, and the 6-byte
    // split-secret gap needs a multiplicity no budget survives — so the
    // pins live here, next to the estimator, while the integration tests
    // in `tests/r2_inf_pb_01_tests.rs` pin the behaviour (peaks, refusals,
    // markers). Fail-before on the round-1 code: tainted 8 vs 20,
    // split-secret 14 vs 20, single-field 10,000,041 vs actual 40,000,059.
    use super::{
        borrowed_secrets, concat_contains_secret, encode_value, projected_size,
        projected_tree_estimate, SecretPattern, TreeEstimate,
    };
    use crate::interop::{
        hiding_placeholder, project_node_with, secret_bytes, secret_table,
        PROJECTION_REDACTION_BUDGET,
    };
    use crate::ir::{InfinityModule, Inode, InterpPart, NodeId, SecretBytes};

    fn estimate_of(module: &InfinityModule, root: NodeId) -> Option<TreeEstimate> {
        let view = borrowed_secrets(module);
        let placeholder = view.placeholder();
        projected_tree_estimate(module, root, &view, placeholder)
    }

    fn projected_of(module: &InfinityModule, root: NodeId) -> crate::interop::Projected {
        let secrets = secret_table(module);
        let raw = secret_bytes(module);
        let placeholder = hiding_placeholder(&secrets);
        let mut budget = 0usize;
        let mut redaction = PROJECTION_REDACTION_BUDGET;
        let mut bytes = 256usize << 20;
        project_node_with(
            module,
            root,
            &secrets,
            &raw,
            placeholder,
            &mut budget,
            &mut redaction,
            &mut bytes,
        )
        .expect("project the probe module")
    }

    #[test]
    fn tainted_interpolation_estimate_matches_projected_size() {
        let mut module = InfinityModule::new();
        let secret = module.push(Inode::Secret(SecretBytes::new(b"hunter2-secret".to_vec())));
        let interp = module.push(Inode::Interpolate {
            parts: vec![InterpPart::Expr(secret)],
        });
        module.set_root(Some(interp));
        let projected = projected_of(&module, interp);
        let size = projected_size(&projected);
        let estimate = estimate_of(&module, interp).expect("the estimate must complete");
        assert_eq!(
            estimate.enc, size,
            "tainted interpolation: enc must equal projected size (round-1 said 8)"
        );
        // A leaf's cumulative work is its exact wire length: no nested
        // `message()` charges inside it.
        assert_eq!(
            estimate.cumulative, estimate.exact,
            "tainted interpolation: cumulative must equal exact for a leaf"
        );
    }

    #[test]
    fn split_secret_interpolation_estimate_is_marker() {
        // The interpolation itself is the root (the secret node only needs
        // to be in the module for the secret table): the estimate is then
        // exactly the interpolation's, so the gap is the 6 raw bytes vs the
        // 12-byte marker and nothing else.
        let mut module = InfinityModule::new();
        let _secret = module.push(Inode::Secret(SecretBytes::new(b"hunter".to_vec())));
        let interp = module.push(Inode::Interpolate {
            parts: vec![
                InterpPart::Literal("hun".into()),
                InterpPart::Literal("ter".into()),
            ],
        });
        module.set_root(Some(interp));
        let projected = projected_of(&module, interp);
        let size = projected_size(&projected);
        let estimate = estimate_of(&module, interp).expect("the estimate must complete");
        assert_eq!(
            estimate.enc, size,
            "split-secret interpolation: enc must equal projected size (round-1 said 14: 8 + the 6 raw bytes, missing the 12-byte marker)"
        );
        assert_eq!(
            estimate.cumulative, estimate.exact,
            "split-secret interpolation: cumulative must equal exact for a leaf"
        );
    }

    #[test]
    fn single_field_cumulative_matches_actual_work() {
        // 10 MB, not 40 MB: at 40 MB the actual cumulative work (~160 MB)
        // trips `encode_value`'s own ceiling, so the work counter is only
        // observable under the ceiling. Same shape, same 4x multiplier.
        let payload = "x".repeat(10_000_000);
        let mut module = InfinityModule::new();
        let text = module.push(Inode::Str(payload));
        let root = module.push(Inode::Table {
            fields: vec![("k".into(), text)],
        });
        module.set_root(Some(root));
        let projected = projected_of(&module, root);
        let size = projected_size(&projected);
        let mut body = Vec::new();
        let mut work = 0usize;
        encode_value(&projected, &mut body, &mut work).expect("encode the projected value");
        let actual = work + body.len();
        let estimate = estimate_of(&module, root).expect("the estimate must complete");
        let cumulative = estimate.cumulative;
        assert_eq!(
            estimate.enc, size,
            "single-field record: enc must equal projected size"
        );
        assert_eq!(
            cumulative, actual,
            "single-field record: cumulative {cumulative} must equal actual work {actual} (round-1 said ~10 MB)"
        );
    }

    #[test]
    fn borrowed_secret_view_matches_secret_table() {
        // The borrowed view must name exactly the secrets `secret_table`
        // names, including a non-UTF-8 literal through its lossy form.
        // (Round 3, M2: the lossy form is materialised here, in the test
        // only, to compare against the table — the production path never
        // builds it.)
        let mut module = InfinityModule::new();
        module.push(Inode::Secret(SecretBytes::new(b"abc".to_vec())));
        let locator = module.push(Inode::Str("def".into()));
        module.push(Inode::SecretRef { locator });
        module.push(Inode::Secret(SecretBytes::new(vec![0xff, 0xfe])));
        let table = secret_table(&module);
        let view = borrowed_secrets(&module);
        let mut viewed: Vec<String> = view
            .patterns()
            .map(|pattern| match pattern {
                SecretPattern::Text(text) => text.to_string(),
                SecretPattern::LossyRaw(secret) => String::from_utf8_lossy(secret.raw).into_owned(),
            })
            .collect();
        viewed.sort();
        let mut table_refs: Vec<&str> = table.iter().map(String::as_str).collect();
        table_refs.sort();
        assert_eq!(
            viewed, table_refs,
            "borrowed view must name exactly the secrets secret_table names"
        );
        // The non-UTF-8 literal matches through its lossy form only.
        let mut scan = usize::MAX;
        assert_eq!(
            view.contains_in("\u{FFFD}\u{FFFD}", &mut scan),
            Some(true),
            "a non-UTF-8 secret must match through its lossy form"
        );
    }

    #[test]
    fn sketch_interpolation_estimate_matches_projected_size() {
        // Round 3, M3 (reviewer sketch): secret a^999b; 250 literal parts
        // of a^1000, then a 20 MB part beginning with b; secret in a
        // sibling field. The secret spans the junction between the last
        // a^1000 part and the 20 MB part, so the whole interpolation
        // redacts to the 12-byte marker. The round-2 estimator spent
        // 269,001,000 scan units on the quadratic boundary search and fell
        // back to the 20.25 MB raw length (enc 20,250,008 for one field);
        // the linear matcher completes the check, so the estimate is the
        // marker and agrees with the projected tree exactly.
        let mut module = InfinityModule::new();
        let secret_text = format!("{}b", "a".repeat(999));
        let secret = module.push(Inode::Secret(SecretBytes::new(secret_text.into_bytes())));
        let mut parts: Vec<InterpPart> = Vec::new();
        for _ in 0..250 {
            parts.push(InterpPart::Literal("a".repeat(1000)));
        }
        let mut big = String::from("b");
        big.push_str(&"c".repeat(20_000_000 - 1));
        parts.push(InterpPart::Literal(big));
        let interp = module.push(Inode::Interpolate { parts });
        let root = module.push(Inode::Table {
            fields: vec![("i".into(), interp), ("s".into(), secret)],
        });
        module.set_root(Some(root));
        let projected = projected_of(&module, root);
        let size = projected_size(&projected);
        let estimate = estimate_of(&module, root).expect("the estimate must complete");
        assert_eq!(
            estimate.enc, size,
            "sketch interpolation: enc must equal projected size (round-2 said 20,250,008 for the interpolation alone)"
        );
        let mut body = Vec::new();
        let mut work = 0usize;
        encode_value(&projected, &mut body, &mut work).expect("encode the projected value");
        let actual = work + body.len();
        assert_eq!(
            estimate.cumulative, actual,
            "sketch interpolation: cumulative must equal actual work"
        );
    }

    #[test]
    fn non_utf8_secret_label_estimate_matches_projected_size() {
        // Round 3, M2: a label holding the lossy form of a non-UTF-8
        // secret redacts to the marker through the incremental lossy
        // matcher (`redacted_replace_len`), and the estimate agrees with
        // the projected tree exactly — the label path never builds the
        // lossy string either.
        let mut module = InfinityModule::new();
        let _secret = module.push(Inode::Secret(SecretBytes::new(vec![0xff, 0xfe])));
        let ident = module.push(Inode::Ident("a\u{FFFD}\u{FFFD}b".to_string()));
        module.set_root(Some(ident));
        let projected = projected_of(&module, ident);
        let size = projected_size(&projected);
        let estimate = estimate_of(&module, ident).expect("the estimate must complete");
        assert_eq!(
            estimate.enc, size,
            "non-UTF-8 secret label: enc must equal projected size"
        );
        assert_eq!(
            estimate.cumulative, estimate.exact,
            "non-UTF-8 secret label: cumulative must equal exact for a leaf"
        );
    }

    #[test]
    fn concat_contains_secret_matches_naive_concatenation() {
        // Round 3, M3: the linear rolling-hash matcher must agree with a
        // naive whole-concatenation `contains` on every small case,
        // including secrets spanning boundaries, overlapping occurrences,
        // empty segments and single-byte secrets. Deterministic xorshift
        // cases over a 3-letter alphabet (to force many near-matches),
        // plus hand-picked boundary cases. The scan is unbounded here so
        // the comparison is about the matcher, not the budget; the
        // budget-exhaustion path is pinned by the test below it.
        fn naive(segments: &[&str], secret: &str) -> bool {
            let joined: String = segments.concat();
            joined.contains(secret)
        }
        fn check(segments: &[&str], secret: &str) {
            let mut starts = Vec::with_capacity(segments.len());
            let mut total = 0usize;
            for segment in segments {
                starts.push(total);
                total += segment.len();
            }
            let mut scan = usize::MAX;
            let got = concat_contains_secret(segments, &starts, total, secret, &mut scan);
            // An empty secret matches nothing by contract (every caller
            // skips empty secrets); the naive oracle would say
            // `contains("")` is true, so it is not the oracle here.
            let expected = if secret.is_empty() {
                Some(false)
            } else {
                Some(naive(segments, secret))
            };
            assert_eq!(got, expected, "segments={segments:?} secret={secret:?}");
        }
        check(&["hun", "ter"], "hunter");
        check(&["hun", "ter"], "hunt");
        check(&["hun", "ter"], "unter");
        check(&["hun", "ter"], "nterx");
        check(&["aaa", "aaa"], "aaaa");
        check(&["aaa", "aaa"], "aaaaa");
        check(&["", "a", "", "b", ""], "ab");
        check(&["", "a", "", "b", ""], "ba");
        check(&["a"], "a");
        check(&["a"], "b");
        check(&["ab", "cd"], "abcd");
        check(&["ab", "cd"], "bc");
        check(&["ab", "cd"], "abcde");
        check(&[], "a");
        check(&["abc"], "");
        check(&["aaaa", "aaaa"], "aaa");
        // Deterministic pseudo-random cases: xorshift32, fixed seed.
        let mut state: u32 = 0x9E37_79B9;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..500 {
            let n_segments = (next() % 5) as usize;
            let mut segments: Vec<String> = Vec::with_capacity(n_segments);
            for _ in 0..n_segments {
                let len = (next() % 7) as usize;
                segments.push(
                    (0..len)
                        .map(|_| (b'a' + (next() % 3) as u8) as char)
                        .collect(),
                );
            }
            let secret_len = (next() % 9) as usize;
            let secret: String = (0..secret_len)
                .map(|_| (b'a' + (next() % 3) as u8) as char)
                .collect();
            let refs: Vec<&str> = segments.iter().map(String::as_str).collect();
            check(&refs, &secret);
        }
    }

    #[test]
    fn concat_contains_secret_scan_exhaustion_returns_none() {
        // The budget path: a concatenation larger than the scan budget
        // cannot be checked, so the matcher reports unknown (the estimate
        // walk then aborts instead of guessing, round 3 M3). With a
        // sufficient budget the same inputs answer exactly.
        let segments = ["abc", "def"];
        let starts = [0usize, 3];
        let mut scan = 5usize; // less than total (6) + secret (3)
        assert_eq!(
            concat_contains_secret(&segments, &starts, 6, "bcd", &mut scan),
            None,
            "an exhausted scan budget must report unknown"
        );
        let mut scan = usize::MAX;
        assert_eq!(
            concat_contains_secret(&segments, &starts, 6, "bcd", &mut scan),
            Some(true),
            "the same spanning secret must be found with budget"
        );
        assert_eq!(
            concat_contains_secret(&segments, &starts, 6, "xyz", &mut scan),
            Some(false),
            "an absent secret must be reported absent with budget"
        );
    }

    #[test]
    fn lossy_contains_does_not_rescan_raw_secret() {
        // R4 High (official R3 finding 1): `lossy_contains` rescanned the
        // entire non-UTF-8 secret to find an anchor for EVERY candidate
        // text, and scanned it again through `lossy_len` when no anchor
        // existed — neither traversal charged to `scan`. Sketch: 60,000
        // one-byte strings + one 16 MiB all-`0xff` secret ~= 1.92 trillion
        // raw-byte inspections. The fix precomputes the lossy length,
        // longest anchor and anchor offset once per secret (see
        // `LossySecret`), so repeated containment checks never reread the
        // raw secret. This test counts the raw bytes the anchor pass
        // streams (test-only counter, `LOSSY_RAW_SCAN_BYTES`): the count
        // is reset after the view is built, so any increment afterwards
        // is a reread. Scale is reduced from the sketch (1 MiB, 200
        // texts) so the fail-before run finishes in seconds; the shape
        // is the same — per-call rereads, not one precompute pass.
        // Fail-before on round-3 code: 209,715,200 reread bytes
        // (200 calls x 1 MiB; the second `lossy_len` rescan is uncounted).
        // The 64-byte bound is slack for other tests in this binary
        // constructing tiny lossy secrets on parallel threads (a few bytes
        // each); the unfixed value is eight orders of magnitude above it.
        let raw = vec![0xffu8; 1 << 20];
        let mut module = InfinityModule::new();
        module.push(Inode::Secret(SecretBytes::new(raw)));
        let view = borrowed_secrets(&module);
        super::LOSSY_RAW_SCAN_BYTES.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut scan = usize::MAX;
        for _ in 0..200 {
            assert_eq!(
                view.contains_in("a", &mut scan),
                Some(false),
                "a one-byte text cannot contain the 1 MiB lossy form"
            );
        }
        let reread = super::LOSSY_RAW_SCAN_BYTES.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            reread <= 64,
            "repeated containment checks reread the raw secret: {reread} raw bytes streamed after the view was built (200 one-byte texts against a 1 MiB all-0xff secret); the anchor pass must run once per secret, not once per text"
        );
    }

    #[test]
    fn lossy_contains_charges_anchor_searches() {
        // R5 High (official R4 finding 1): `lossy_contains` called
        // `slice.find(anchor_str)` once per overlapping anchor hit
        // without charging the search, while `lossy_match_at` charged
        // only 1 byte per hit (first-byte mismatch on U+FFFD). Sketch:
        // secret `[0xff] + "a"^A`, lossy form U+FFFD + "a"^A, anchor
        // "a"^A, against text "a"^N, N ≈ 2A — every position is an
        // anchor hit, each fresh find rematches the long anchor, so the
        // uncharged work is Θ(A·(N-A)) against O(N) charged. The fix
        // charges each search (`slice.len() + anchor.len()`, the linear
        // bound of the std searcher) against `scan` before searching and
        // reports unknown (`None`) on exhaustion — the caller falls back
        // to the raw length, fail-closed. This test proves the charge
        // with a bounded scan: fixed code returns `None` after a few
        // searches, unfixed code returns `Some(false)` after ~8,000
        // uncharged finds. Scale is reduced from the sketch (A = 8,000,
        // N = 16,000) so the fail-before run finishes in seconds; the
        // shape is the same — dense overlapping long-anchor hits.
        // Fail-before on round-4 code: `Some(false)` with 8,002 find
        // calls (live count recorded in the R5 handover).
        // The find-call bound is slack for other tests in this binary
        // constructing lossy secrets on parallel threads; the unfixed
        // value is two orders of magnitude above it.
        let mut raw = vec![0xffu8];
        raw.extend(std::iter::repeat_n(b'a', 8_000));
        let mut module = InfinityModule::new();
        module.push(Inode::Secret(SecretBytes::new(raw)));
        let view = borrowed_secrets(&module);
        let text = "a".repeat(16_000);
        // Bounded scan: the fix charges ~24,000 per search, so the scan
        // is spent after a few hits and the answer is unknown. The call
        // count is read before asserting, so the fail-before log shows
        // the live unfixed count.
        super::LOSSY_ANCHOR_FIND_CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut scan = 100_000usize;
        let result = view.contains_in(&text, &mut scan);
        let calls = super::LOSSY_ANCHOR_FIND_CALLS.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            result,
            None,
            "a bounded scan must report unknown once the per-search charge exhausts it; got {result:?} after {calls} anchor searches"
        );
        assert!(
            calls <= 64,
            "dense overlapping anchor hits must be bounded by the scan: {calls} anchor searches on a 100,000-unit scan (16,000-byte text, 8,000-byte anchor); the search charge must bound the work"
        );
        // Ample scan: the exact answer is preserved — the lossy form
        // (U+FFFD + "a"^8,000) genuinely does not occur in "a"^16,000 —
        // and the matcher still walks every overlapping hit (it must not
        // skip one to save work).
        super::LOSSY_ANCHOR_FIND_CALLS.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut scan = usize::MAX;
        assert_eq!(
            view.contains_in(&text, &mut scan),
            Some(false),
            "with ample scan the dense-overlap case must answer exactly: the lossy form does not occur"
        );
        let calls = super::LOSSY_ANCHOR_FIND_CALLS.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            calls > 1_000,
            "with ample scan the matcher must still walk the overlapping hits, not skip them: {calls} anchor searches for 8,001 overlapping positions"
        );
    }
}
