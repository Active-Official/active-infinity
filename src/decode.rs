//! Decoder: `AINF` bytes → canonical [`InfinityModule`].
//!
//! Decoding never runs on unvalidated bytes: [`decode`] validates first and
//! returns a [`crate::validate::Validated`] internally, so a decoded module is
//! guaranteed to satisfy every structural invariant (bounds, sorted tables,
//! acyclicity, reachability, hash). Materialisation is a straightforward
//! translation of validated records into the owned IR; the zero-copy path
//! lives in [`crate::view`] for callers that do not need ownership.

// Module-level: item docs for this layer live in docs/spec/layout.md and
// docs/spec/streaming.md; the crate root keeps deny(missing_docs) for the
// hand-written public surface.
#![allow(missing_docs)]

use crate::error::{Error, Result};
use crate::ir::{
    Annotation, AnnotationKind, Constraint, InfinityModule, Inode, InterpPart, NodeId, PatchOp,
    ProvEntry, ProvValue, Provenance, SchemaFieldSpec, TypeSpec,
};
use crate::layout::{
    DecodeOpts, Section, ANN_KIND_AI_IMMUTABLE, ANN_KIND_CONSTRAINT, ANN_KIND_INTENT,
};
use crate::validate::Validated;

use std::mem::size_of;

/// Defence-in-depth (INF-L01): every cast and range in this file is safe
/// *conditional* on the `Validated` invariant -- the validator range-checks
/// each record before any decoder runs -- but nothing in this file checked
/// that locally. These helpers make the decoder defend itself as well, so
/// a future `Validated` constructor or a validator regression turns into a
/// clean `Error::Node` / `Error::Type` instead of a truncating `as` cast, a
/// wrapping range, or a `Vec::with_capacity` abort. On a validated image
/// every check passes (ranges are bounded by totals far below 2^32), so the
/// behaviour is unchanged.
///
/// Checked `u64 -> u32` for a node-record field; `Error::Node` on overflow.
fn node_u32(value: u64, id: u32) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::Node {
        id,
        reason: "record field out of u32 range",
    })
}

/// Checked `start + len` for a `u32` node-table range; `Error::Node` on
/// overflow. The loop that follows still fails cleanly through the
/// bounds-checked accessor if the range runs past the table.
fn node_range_end(start: u32, len: u32, id: u32) -> Result<u32> {
    start.checked_add(len).ok_or(Error::Node {
        id,
        reason: "record range overflows u32",
    })
}

/// Checked `start + len` for a `u32` type-table range; `Error::Type` on
/// overflow.
fn type_range_end(start: u32, len: u32, id: u32) -> Result<u32> {
    start.checked_add(len).ok_or(Error::Type {
        id,
        reason: "type range overflows u32",
    })
}

/// Bound a `Vec::with_capacity` hint (INF-L01): `rec.b` is a `u64` straight
/// off the wire record, and `with_capacity` aborts on capacity overflow
/// *before* any bounds check runs. Cap the hint at the size of the table
/// the range draws from -- a validated image never asks for more (the
/// validator packs each node's range inside its table), so the cap is
/// behaviour-preserving -- and let the loop below fail cleanly on the first
/// out-of-range accessor if the validator ever regresses.
fn capacity_hint(want: u64, table_entries: u32) -> usize {
    usize::try_from(want)
        .unwrap_or(usize::MAX)
        .min(table_entries as usize)
}

/// Decode with default options (hash verified, canonical form proved --
/// INF-02). Use `decode_with(bytes, DecodeOpts { verify_canonical: false,
/// ..Default::default() })` for the lenient path on trusted or migration
/// input: the hash is still verified, only the canonical-form proof is
/// skipped.
pub fn decode(bytes: &[u8]) -> Result<InfinityModule> {
    decode_with(bytes, DecodeOpts::default())
}

/// Decode with explicit options.
pub fn decode_with(bytes: &[u8], opts: DecodeOpts) -> Result<InfinityModule> {
    let validated = Validated::new(bytes, opts)?;
    decode_validated(&validated)
}

/// Materialise an already validated image.
pub fn decode_validated(validated: &Validated<'_>) -> Result<InfinityModule> {
    check_decoded_budget(validated)?;
    let count = validated.node_count();
    let mut nodes = Vec::with_capacity(count as usize);
    for index in 0..count {
        nodes.push(decode_node(validated, NodeId(index))?);
    }
    let root = validated.root()?;
    let bindings: Vec<(String, NodeId)> = validated
        .bindings()?
        .into_iter()
        .map(|(name, id)| (name.to_string(), id))
        .collect();

    let mut annotations =
        Vec::with_capacity(validated.span(crate::layout::Section::Annotations).count as usize);
    for index in 0..validated.span(crate::layout::Section::Annotations).count {
        let (node, kind, a, b) = validated.annotation(index)?;
        let kind = match kind {
            ANN_KIND_INTENT => AnnotationKind::Intent(validated.string(a)?.to_string()),
            ANN_KIND_CONSTRAINT => AnnotationKind::Constraint {
                source: validated.string(a)?.to_string(),
                expr: NodeId(b),
            },
            ANN_KIND_AI_IMMUTABLE => AnnotationKind::AiImmutable(a == 1),
            _ => {
                return Err(Error::Annotation {
                    id: index,
                    reason: "unknown annotation kind",
                })
            }
        };
        annotations.push(Annotation {
            node: NodeId(node),
            kind,
        });
    }

    let provenance = validated.provenance()?;
    let mut module = InfinityModule::from_parts(nodes, root, bindings, annotations, provenance);
    module.set_extensions(decode_extensions(validated)?);
    // Keep the depth budget the wire pass enforced: passing 0 here would let a
    // deep materialised module escape the ceiling downstream.
    module.validate_structure(
        validated.limits_snapshot().max_nodes as u64,
        validated.limits_snapshot().max_depth,
    )?;
    Ok(module)
}

/// Refuse an image whose decoded form would exceed
/// `Limits::max_decoded_bytes` (INF-01, R2-INF-DEC-01).
///
/// Every payload byte `decode_validated` is about to clone as owned data is
/// charged here, per use, before any cloning happens, and every record struct
/// or tuple slot listed below is charged on top of its payload, including the
/// `String` slot of each constraint enum item, charged per item
/// (CAND-R2-INF-DEC-03-R3-F1-R1-F1). A string referenced by N
/// nodes is charged N times, a blob payload once per `Blob` node that carries
/// it, a named unit once per `Quantity` node, a type-enum member once per
/// `SchemaField` that names the type (the type table is an indirection the
/// per-string count cannot see — the member string is directly referenced
/// exactly once, by the interned type entry, while decode clones it once
/// per referencing node). Annotation strings, binding names, extension
/// payloads and provenance strings are charged the same way. On top of the
/// payload bytes, each annotation charges `size_of::<Annotation>()`, each
/// provenance entry charges `size_of::<ProvEntry>()`, each extension
/// charges `size_of::<(u64, Vec<u8>)>()`, each table/schema-table field
/// charges `size_of::<(String, NodeId)>()`, each array child charges
/// `size_of::<NodeId>()`, each type-enum member charges
/// `size_of::<String>()` per referencing `SchemaField`, each binding
/// charges `size_of::<(&str, NodeId)>()` plus `size_of::<(String, NodeId)>()`,
/// and each Interpolate part charges `size_of::<InterpPart>()` on top of its
/// literal text, and each constraint enum item charges `size_of::<String>()`
/// on top of its text: a
/// record with no string payload (`AiImmutable`, `Int`/`Flag`/`Hash`, an
/// empty extension payload, an empty field name, an empty enum member)
/// still allocates a full
/// struct on push, and charging only payload bytes let 50,000 zero-payload
/// annotations (2,000,000 bytes of structs on 64-bit) pass a 1 MiB budget
/// (R2-INF-DEC-03 rework 2, F1) -- and 65,536 zero-payload extensions
/// (2,097,152 bytes of tuples on 64-bit) the same until CAND-R2-INF-DEC-03-R3-F1,
/// and 262,144 four-field tables (33,554,432 bytes of field Vecs on 64-bit under a
/// 1,048,576-byte name charge) the same until CAND-R2-INF-DEC-03-R3-F2,
/// and 209,715 five-char bindings (11,744,040 bytes of tuples on 64-bit
/// under a 1,048,575-byte name charge) the same until
/// CAND-R2-INF-DEC-03-R3-F3,
/// and one 65,536-empty-member enum named by one SchemaField (1,572,864
/// bytes of member `String`s on 64-bit under a 0-byte member-text charge) the same
/// until CAND-R2-INF-DEC-03-R3-F2-R1-F1, and one Array root holding
/// 2,097,152 copies of one Null (8,388,608 bytes of elements Vec under a
/// 0-byte charge) the same until CAND-R2-INF-DEC-03-R3-F2-CHILDREN,
/// and one Interpolate node with 65,536 `Expr` parts (1,572,864 bytes of
/// parts Vec on 64-bit under a 0-byte charge) the same until
/// CAND-R2-INF-DEC-03-R3-F2-PARTS, and one Constrained node with 1,048,576
/// one-byte enum items (one `String` slot per item on top of a one-byte
/// per-item text charge) the same until CAND-R2-INF-DEC-03-R3-F1-R1-F1.
/// This intentionally diverges from
/// `InfinityModule::decoded_payload_bytes` (`src/ir.rs`), which counts
/// payload bytes only: the budget bounds materialised memory including
/// record structs, while `decoded_payload_bytes` measures payload per
/// reference for the stream delta charge (INF-05). The running total uses
/// checked `u64` arithmetic and trips the budget the moment it exceeds it,
/// so the pre-pass itself allocates nothing but the per-type member table
/// (bounded by `max_types` entries) and refuses before the clone loop
/// runs. An image that passes has decoded output bounded by the ceiling
/// plus the node arena (`max_nodes` entries); `validate()` and the
/// zero-copy `view` path do not call this and are unaffected.
///
/// The metadata-only accessors (`decode_provenance_with` and
/// `decode_annotations_with`) run this same pre-pass, so they refuse on
/// the total charge even for record classes they never materialise
/// (CAND-R2-INF-DEC-03-R3-F1-R1-L5).
/// Binding tuples are charged here too (CAND-R2-INF-DEC-03-R3-F3-R1-L4),
/// so a binding flood refuses through those accessors as well.
fn check_decoded_budget(validated: &Validated<'_>) -> Result<()> {
    let budget = validated.limits_snapshot().max_decoded_bytes;
    let mut total: u64 = 0;
    let charge = |total: &mut u64, bytes: u64| -> Result<()> {
        *total = total.checked_add(bytes).ok_or(Error::Limit {
            kind: "decoded bytes",
            limit: budget,
        })?;
        if *total > budget {
            return Err(Error::Limit {
                kind: "decoded bytes",
                limit: budget,
            });
        }
        Ok(())
    };
    // Materialised bytes of each type entry's enum members, computed once
    // per type (not once per referencing node): only code 8 (`Enum`) clones
    // strings, and only its `AUX_TYPE_ENUM_ITEM` aux records do. Each member
    // costs one `String` slot, charged at `size_of::<String>()`, plus its text, per referencing
    // `SchemaField` -- the slot is charged here so the per-type figure
    // matches what `decode_type` clones per node. The sum is saturated, not
    // budget-checked, here: it is only a per-type figure, and the budget
    // trips when a `SchemaField` actually charges it below.
    let type_count = validated.span(crate::layout::Section::Types).count;
    let mut type_cost: Vec<u64> = Vec::with_capacity(type_count as usize);
    for index in 0..type_count {
        let (code, _flags, start, len) = validated.type_entry(index)?;
        let mut cost: u64 = 0;
        if code == 8 {
            let end = type_range_end(start, len, index)?;
            for offset in start..end {
                let (tag, value) = validated.aux(offset)?;
                if tag == crate::layout::AUX_TYPE_ENUM_ITEM {
                    // CAND-R2-INF-DEC-03-R3-F2-R1-F1 (CRITICAL): every member
                    // materialises one `String`, charged at `size_of::<String>()`, per
                    // referencing `SchemaField`, even when it is empty, so the
                    // slot cost is charged per member on top of the member
                    // text. Charging only the text let one 65,536-empty-member
                    // enum pass a 1 MiB budget while materialising 1,572,864
                    // bytes of member Strings on 64-bit per referencing field.
                    cost = cost.saturating_add(
                        size_of::<String>() as u64 + validated.string(value)?.len() as u64,
                    );
                }
            }
        }
        type_cost.push(cost);
    }
    let count = validated.node_count();
    for index in 0..count {
        let id = NodeId(index);
        let rec = validated.node(id)?;
        match rec.kind {
            4 => charge(&mut total, validated.string(rec.aux)?.len() as u64)?,
            6 => charge(
                &mut total,
                validated.unit_name_len(node_u32(rec.a, index)?)?,
            )?,
            7 => {
                let start = node_u32(rec.a, index)?;
                let end = node_range_end(start, node_u32(rec.b, index)?, index)?;
                // CAND-R2-INF-DEC-03-R3-F2-CHILDREN (HIGH): every child
                // materialises one `NodeId` (4 bytes measured) in the
                // elements Vec even when the child node itself costs 0 (a
                // Null child charges nothing), so the slot cost is charged
                // per child. Charging nothing let one Array root holding
                // 2,097,152 copies of one Null pass a 1 MiB budget while
                // materialising 8,388,608 bytes of elements Vec.
                // `capacity_hint` is exact (the min of the child count and
                // the children-table size), so the per-child charge is the
                // materialised size, not a lower bound.
                for _offset in start..end {
                    charge(&mut total, size_of::<NodeId>() as u64)?;
                }
            }
            8 | 20 => {
                let start = node_u32(rec.a, index)?;
                let end = node_range_end(start, node_u32(rec.b, index)?, index)?;
                for offset in start..end {
                    let (name, _node) = validated.field(offset)?;
                    // CAND-R2-INF-DEC-03-R3-F2 (HIGH): every field materialises
                    // one `(String, NodeId)` tuple, charged at `size_of::<(String, NodeId)>()`, even when
                    // its name is empty, so the tuple cost is charged per field
                    // on top of the name length. Charging only the name lengths
                    // let 262,144 four-field tables (1,048,576 bytes of names,
                    // exactly the 1 MiB budget) pass while materialising
                    // 33,554,432 bytes of field Vecs on 64-bit.
                    charge(&mut total, size_of::<(String, NodeId)>() as u64)?;
                    charge(&mut total, validated.string(name)?.len() as u64)?;
                }
            }
            9 => charge(
                &mut total,
                validated.secret(node_u32(rec.a, index)?)?.len() as u64,
            )?,
            12 | 13 => charge(&mut total, validated.string(rec.aux)?.len() as u64)?,
            14 => {
                let start = node_u32(rec.a, index)?;
                let end = node_range_end(start, node_u32(rec.b, index)?, index)?;
                for offset in start..end {
                    let (tag, value) = validated.part(offset)?;
                    // CAND-R2-INF-DEC-03-R3-F2-PARTS (HIGH): every part
                    // materialises one `InterpPart`, charged at `size_of::<InterpPart>()`, in
                    // the parts Vec even when the part itself costs 0 (an
                    // `Expr` part charges nothing else; an empty `Literal`
                    // part charges no payload), so the slot cost is charged
                    // per part on top of the literal text. Charging only the
                    // text let one Interpolate node with 65,536 `Expr` parts
                    // pass a 1 MiB budget while materialising 1,572,864
                    // bytes of parts Vec on 64-bit. The slot charge is NOT a double
                    // count for `Literal` parts: the text charge covers the
                    // String's heap payload (its length) while the slot
                    // charge covers the `InterpPart` enum itself in
                    // the Vec -- disjoint memory, the same split the field
                    // arm makes between the `(String, NodeId)` tuple and the
                    // name length. `capacity_hint` is exact (the min of the
                    // part count and the parts-table size), so the per-part
                    // charge is the materialised size, not a lower bound.
                    charge(&mut total, size_of::<InterpPart>() as u64)?;
                    if tag == crate::layout::PART_LITERAL {
                        charge(&mut total, validated.string(value)?.len() as u64)?;
                    }
                }
            }
            17 => {
                let start = node_u32(rec.b, index)?;
                let end = node_range_end(start, node_u32(rec.c, index)?, index)?;
                for offset in start..end {
                    let (tag, value) = validated.aux(offset)?;
                    if tag == crate::layout::AUX_CONSTRAINT_ENUM_ITEM
                        || tag == crate::layout::AUX_CONSTRAINT_PATTERN
                        || tag == crate::layout::AUX_CONSTRAINT_CUSTOM
                    {
                        // CAND-R2-INF-DEC-03-R3-F1-R1-F1 (HIGH): every enum
                        // item materialises one `String` in the `Vec<String>`
                        // `decode_constraint` builds, charged at
                        // `size_of::<String>()` per item on top of the item
                        // text. Charging only the text let one Constrained
                        // node with 1,048,576 one-byte items pass a 1 MiB
                        // budget while materialising one `String` slot per
                        // item. Pattern/custom payloads are single `String`s,
                        // not Vec elements, so they carry no slot charge.
                        if tag == crate::layout::AUX_CONSTRAINT_ENUM_ITEM {
                            charge(&mut total, size_of::<String>() as u64)?;
                        }
                        charge(&mut total, validated.string(value)?.len() as u64)?;
                    }
                }
            }
            18 => {
                let start = node_u32(rec.b, index)?;
                let end = node_range_end(start, node_u32(rec.c, index)?, index)?;
                for offset in start..end {
                    let (tag, value) = validated.aux(offset)?;
                    if tag == crate::layout::AUX_PATCH_PATH
                        || tag == crate::layout::AUX_PATCH_RENAME_TO
                    {
                        charge(&mut total, validated.string(value)?.len() as u64)?;
                    }
                }
            }
            19 => {
                charge(
                    &mut total,
                    type_cost.get(rec.aux as usize).copied().unwrap_or(0),
                )?;
                let start = node_u32(rec.b, index)?;
                let end = node_range_end(start, node_u32(rec.c, index)?, index)?;
                for offset in start..end {
                    let (tag, value) = validated.aux(offset)?;
                    if tag == crate::layout::AUX_SCHEMA_DEPRECATED {
                        charge(&mut total, validated.string(value)?.len() as u64)?;
                    }
                }
            }
            23 => {
                charge(&mut total, validated.string(rec.aux)?.len() as u64)?;
                if rec.flags & crate::layout::NODE_FLAG_1 != 0 {
                    charge(
                        &mut total,
                        validated.blob(node_u32(rec.a, index)?)?.len() as u64,
                    )?;
                }
            }
            _ => {}
        }
    }
    for index in 0..validated.span(crate::layout::Section::Annotations).count {
        let (_node, kind, a, _b) = validated.annotation(index)?;
        // R2-INF-DEC-03 rework 2 (F1, HIGH): every annotation materialises
        // one `Annotation` struct, charged at `size_of::<Annotation>()`, even when its kind
        // carries no string (`AiImmutable`), so the struct cost is charged
        // per annotation on top of the payload string. Charging only the
        // string let 50,000 zero-payload annotations (2,000,000 bytes of
        // structs on 64-bit) pass a 1 MiB budget.
        charge(&mut total, size_of::<Annotation>() as u64)?;
        if kind == ANN_KIND_INTENT || kind == ANN_KIND_CONSTRAINT {
            charge(&mut total, validated.string(a)?.len() as u64)?;
        }
    }
    // CAND-R2-INF-DEC-03-R3-F3 (MEDIUM): every binding materialises two
    // tuples -- one `(&str, NodeId)` from `Validated::bindings()` (the
    // transient `Vec<(&str, NodeId)>` `decode_validated` maps into owned
    // `String`s) and one `(String, NodeId)` from `decode_validated` -- on
    // top of the name length, so `size_of::<(&str, NodeId)>()` plus
    // `size_of::<(String, NodeId)>()` per binding are charged here. The
    // charge uses `size_of`, never a literal: the tuple sizes are
    // architecture-dependent, so no byte count is stated here. Charging
    // only the name lengths let 209,715 five-char names (1,048,575 bytes
    // of names, just under a 1 MiB budget) pass while materialising
    // 11,744,040 bytes of tuples on 64-bit. The loop reads one record
    // at a time through `binding_entry` instead of `Validated::bindings()`,
    // so the pre-pass itself allocates nothing here -- the old loop
    // allocated the whole `Vec<(&str, NodeId)>` before charging a byte.
    for index in 0..validated.binding_count()? {
        let (name, _id) = validated.binding_entry(index)?;
        charge(&mut total, size_of::<(&str, NodeId)>() as u64)?;
        charge(&mut total, size_of::<(String, NodeId)>() as u64)?;
        charge(&mut total, validated.string(name)?.len() as u64)?;
    }
    charge(&mut total, validated.provenance_string_bytes()?)?;
    // R2-INF-DEC-03 rework 2 (F1, HIGH, provenance analogue): every entry
    // materialises one `ProvEntry` struct, charged at `size_of::<ProvEntry>()`, even when its
    // value carries no string (`Int`/`Flag`/`Hash`), so the struct cost is
    // charged per entry on top of the key and `Text` lengths. Charging only
    // the strings let 65,536 zero-text `Flag` entries (4,194,304 bytes of
    // structs on 64-bit, 393,216 bytes of keys) pass a 1 MiB budget.
    charge(
        &mut total,
        (validated.provenance_entry_count()?)
            .checked_mul(size_of::<ProvEntry>() as u64)
            .ok_or(Error::Limit {
                kind: "decoded bytes",
                limit: budget,
            })?,
    )?;
    for index in 0..validated.span(crate::layout::Section::Extensions).count {
        let (_tag, _offset, len) = validated.extension_entry(index)?;
        // CAND-R2-INF-DEC-03-R3-F1 (HIGH): every extension materialises
        // one `(u64, Vec<u8>)` tuple, charged at `size_of::<(u64, Vec<u8>)>()`, even when its
        // payload is empty, so the tuple cost is charged per extension on
        // top of the payload bytes. Charging only the lengths let 65,536
        // zero-payload extensions (2,097,152 bytes of tuples on 64-bit) pass a
        // 1 MiB budget.
        charge(&mut total, size_of::<(u64, Vec<u8>)>() as u64)?;
        charge(&mut total, len as u64)?;
    }
    Ok(())
}

/// Read the extension directory and its payloads back into the module.
fn decode_extensions(validated: &Validated<'_>) -> Result<Vec<(u64, Vec<u8>)>> {
    let count = validated.span(crate::layout::Section::Extensions).count;
    let mut out = Vec::with_capacity(count as usize);
    for index in 0..count {
        let (tag, offset, len) = validated.extension_entry(index)?;
        out.push((tag, validated.extension_payload(offset, len)?.to_vec()));
    }
    Ok(out)
}

fn decode_node(validated: &Validated<'_>, id: NodeId) -> Result<Inode> {
    let rec = validated.node(id)?;
    let node = match rec.kind {
        0 => Inode::Null,
        1 => Inode::Bool(rec.a == 1),
        2 => Inode::Int(rec.a as i64),
        3 => Inode::Float(f64::from_bits(rec.a)),
        4 => Inode::Str(validated.string(rec.aux)?.to_string()),
        5 => Inode::DurationMs(rec.a),
        6 => Inode::Quantity {
            value: NodeId(rec.aux),
            unit: validated.unit(node_u32(rec.a, id.0)?)?,
        },
        7 => {
            let start = node_u32(rec.a, id.0)?;
            let end = node_range_end(start, node_u32(rec.b, id.0)?, id.0)?;
            let mut elements = Vec::with_capacity(capacity_hint(
                rec.b,
                validated.span(Section::Children).count,
            ));
            for offset in start..end {
                elements.push(NodeId(validated.child(offset)?));
            }
            Inode::Array { elements }
        }
        8 => {
            let start = node_u32(rec.a, id.0)?;
            let end = node_range_end(start, node_u32(rec.b, id.0)?, id.0)?;
            let mut fields =
                Vec::with_capacity(capacity_hint(rec.b, validated.span(Section::Fields).count));
            for offset in start..end {
                let (name, node) = validated.field(offset)?;
                fields.push((validated.string(name)?.to_string(), node));
            }
            Inode::Table { fields }
        }
        9 => Inode::Secret(crate::ir::SecretBytes::new(
            validated.secret(node_u32(rec.a, id.0)?)?.to_vec(),
        )),
        10 => Inode::SecretRef {
            locator: NodeId(node_u32(rec.a, id.0)?),
        },
        11 => Inode::Ref(NodeId(node_u32(rec.a, id.0)?)),
        12 => Inode::Env {
            name: validated.string(rec.aux)?.to_string(),
            default: if rec.a == u32::MAX as u64 {
                None
            } else {
                Some(NodeId(node_u32(rec.a, id.0)?))
            },
        },
        13 => Inode::Ident(validated.string(rec.aux)?.to_string()),
        14 => {
            let start = node_u32(rec.a, id.0)?;
            let end = node_range_end(start, node_u32(rec.b, id.0)?, id.0)?;
            let mut parts =
                Vec::with_capacity(capacity_hint(rec.b, validated.span(Section::Parts).count));
            for offset in start..end {
                let (tag, value) = validated.part(offset)?;
                parts.push(match tag {
                    crate::layout::PART_LITERAL => {
                        InterpPart::Literal(validated.string(value)?.to_string())
                    }
                    _ => InterpPart::Expr(NodeId(value)),
                });
            }
            Inode::Interpolate { parts }
        }
        15 => Inode::Binary {
            op: crate::ir::BinOp::from_code(rec.aux).ok_or(Error::Node {
                id: id.0,
                reason: "unknown binary operator",
            })?,
            lhs: NodeId(node_u32(rec.a, id.0)?),
            rhs: NodeId(node_u32(rec.b, id.0)?),
        },
        16 => Inode::Unary {
            op: crate::ir::UnOp::from_code(rec.aux).ok_or(Error::Node {
                id: id.0,
                reason: "unknown unary operator",
            })?,
            expr: NodeId(node_u32(rec.a, id.0)?),
        },
        17 => Inode::Constrained {
            target: NodeId(node_u32(rec.a, id.0)?),
            constraint: decode_constraint(
                validated,
                id,
                rec.aux,
                node_u32(rec.b, id.0)?,
                node_u32(rec.c, id.0)?,
            )?,
        },
        18 => Inode::Patch(decode_patch(
            validated,
            id,
            rec.aux,
            node_u32(rec.b, id.0)?,
            node_u32(rec.c, id.0)?,
        )?),
        19 => Inode::SchemaField(decode_schema_field(
            validated,
            id,
            rec.aux,
            node_u32(rec.b, id.0)?,
            node_u32(rec.c, id.0)?,
        )?),
        20 => {
            let start = node_u32(rec.a, id.0)?;
            let end = node_range_end(start, node_u32(rec.b, id.0)?, id.0)?;
            let mut fields =
                Vec::with_capacity(capacity_hint(rec.b, validated.span(Section::Fields).count));
            for offset in start..end {
                let (name, node) = validated.field(offset)?;
                fields.push((validated.string(name)?.to_string(), node));
            }
            Inode::SchemaTable {
                fields,
                closed: rec.flags & crate::layout::NODE_FLAG_0 != 0,
            }
        }
        21 => Inode::SchemaArray {
            element: NodeId(node_u32(rec.a, id.0)?),
        },
        22 => Inode::Semantic {
            tag: crate::ir::SemanticTag::from_code(rec.aux).ok_or(Error::Node {
                id: id.0,
                reason: "unknown semantic tag",
            })?,
            inner: NodeId(node_u32(rec.a, id.0)?),
        },
        23 => {
            let blob_id = node_u32(rec.a, id.0)?;
            let (hash, _, _) = validated.blob_entry(blob_id)?;
            let payload = if rec.flags & crate::layout::NODE_FLAG_1 != 0 {
                Some(validated.blob(blob_id)?.to_vec())
            } else {
                None
            };
            Inode::Blob {
                hash,
                size: rec.b,
                tainted: rec.flags & crate::layout::NODE_FLAG_0 != 0,
                media_type: validated.string(rec.aux)?.to_string(),
                payload,
            }
        }
        24 => Inode::ContentAddressed {
            media_type: NodeId(node_u32(rec.a, id.0)?),
            data: NodeId(node_u32(rec.b, id.0)?),
        },
        _ => {
            return Err(Error::Node {
                id: id.0,
                reason: "unknown node kind",
            })
        }
    };
    Ok(node)
}

fn decode_constraint(
    validated: &Validated<'_>,
    id: NodeId,
    kind: u32,
    start: u32,
    len: u32,
) -> Result<Constraint> {
    let mut min = None;
    let mut max = None;
    // CAND-R2-INF-DEC-03-R3-F1-R1-F1 (HIGH) + CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R1-RES2
    // (LOW, row 1347): reserve exactly the aux count, so the allocation
    // matches the per-item slot charge in `check_decoded_budget` one-for-one.
    // For an ENUM constraint every aux record is an enum item (the validator
    // refuses any other tag for that kind, src/validate.rs), so capacity ==
    // item count exactly. For the other kinds `items` stays empty, so
    // reserving for them would hold uncharged `String` slots that are dropped
    // on return (row 1502, CAND-R2-INF-DEC-03-R3-F1-R1-F1-R1-F1, LOW):
    // reserve only for ENUM. `len` is bounded by the aux table, so the
    // reservation cannot exceed `max_aux` entries. Without the ENUM
    // reservation, doubling growth retains capacity up to ~2x the item count
    // on top of the charged text.
    let mut items = if kind == crate::layout::CONSTRAINT_KIND_ENUM {
        Vec::with_capacity(len as usize)
    } else {
        Vec::new()
    };
    let mut pattern = None;
    let mut custom = None;
    let end = node_range_end(start, len, id.0)?;
    for offset in start..end {
        let (tag, value) = validated.aux(offset)?;
        match tag {
            crate::layout::AUX_CONSTRAINT_MIN => min = Some(validated.number(value)?),
            crate::layout::AUX_CONSTRAINT_MAX => max = Some(validated.number(value)?),
            crate::layout::AUX_CONSTRAINT_ENUM_ITEM => {
                items.push(validated.string(value)?.to_string())
            }
            crate::layout::AUX_CONSTRAINT_PATTERN => {
                pattern = Some(validated.string(value)?.to_string())
            }
            crate::layout::AUX_CONSTRAINT_CUSTOM => {
                custom = Some(validated.string(value)?.to_string())
            }
            _ => {
                return Err(Error::Node {
                    id: id.0,
                    reason: "unknown constraint aux tag",
                })
            }
        }
    }
    let constraint = match kind {
        crate::layout::CONSTRAINT_KIND_MIN_MAX => Constraint::MinMax { min, max },
        crate::layout::CONSTRAINT_KIND_ENUM => Constraint::Enum(items),
        crate::layout::CONSTRAINT_KIND_PATTERN => {
            Constraint::Pattern(pattern.ok_or(Error::Node {
                id: id.0,
                reason: "pattern constraint without a pattern",
            })?)
        }
        crate::layout::CONSTRAINT_KIND_ODD => Constraint::Odd,
        crate::layout::CONSTRAINT_KIND_CUSTOM => Constraint::Custom(custom.ok_or(Error::Node {
            id: id.0,
            reason: "custom constraint without a payload",
        })?),
        _ => {
            return Err(Error::Node {
                id: id.0,
                reason: "unknown constraint kind",
            })
        }
    };
    Ok(constraint)
}

fn decode_patch(
    validated: &Validated<'_>,
    id: NodeId,
    kind: u32,
    start: u32,
    len: u32,
) -> Result<PatchOp> {
    let mut path = None;
    let mut value = None;
    let mut to = None;
    let end = node_range_end(start, len, id.0)?;
    for offset in start..end {
        let (tag, item) = validated.aux(offset)?;
        match tag {
            crate::layout::AUX_PATCH_PATH => path = Some(validated.string(item)?.to_string()),
            crate::layout::AUX_PATCH_VALUE => value = Some(NodeId(item)),
            crate::layout::AUX_PATCH_RENAME_TO => to = Some(validated.string(item)?.to_string()),
            _ => {
                return Err(Error::Node {
                    id: id.0,
                    reason: "unknown patch aux tag",
                })
            }
        }
    }
    let path = path.ok_or(Error::Node {
        id: id.0,
        reason: "patch without a path",
    })?;
    let op = match kind {
        crate::layout::PATCH_KIND_SET => PatchOp::Set {
            path,
            value: value.ok_or(Error::Node {
                id: id.0,
                reason: "set patch without a value",
            })?,
        },
        crate::layout::PATCH_KIND_REMOVE => PatchOp::Remove { path },
        crate::layout::PATCH_KIND_RENAME => PatchOp::Rename {
            from: path,
            to: to.ok_or(Error::Node {
                id: id.0,
                reason: "rename patch without a destination",
            })?,
        },
        _ => {
            return Err(Error::Node {
                id: id.0,
                reason: "unknown patch kind",
            })
        }
    };
    Ok(op)
}

fn decode_schema_field(
    validated: &Validated<'_>,
    id: NodeId,
    type_id: u32,
    start: u32,
    len: u32,
) -> Result<SchemaFieldSpec> {
    let typ = decode_type(validated, type_id)?;
    let mut spec = SchemaFieldSpec::bare(typ);
    let end = node_range_end(start, len, id.0)?;
    for offset in start..end {
        let (tag, value) = validated.aux(offset)?;
        match tag {
            crate::layout::AUX_SCHEMA_MIN => spec.min = Some(NodeId(value)),
            crate::layout::AUX_SCHEMA_MAX => spec.max = Some(NodeId(value)),
            crate::layout::AUX_SCHEMA_MIN_LEN => spec.min_len = Some(NodeId(value)),
            crate::layout::AUX_SCHEMA_MAX_LEN => spec.max_len = Some(NodeId(value)),
            crate::layout::AUX_SCHEMA_PATTERN => spec.pattern = Some(NodeId(value)),
            crate::layout::AUX_SCHEMA_DEFAULT => spec.default = Some(NodeId(value)),
            crate::layout::AUX_SCHEMA_DEPRECATED => {
                spec.deprecated = Some(validated.string(value)?.to_string())
            }
            _ => {
                return Err(Error::Node {
                    id: id.0,
                    reason: "unknown schema aux tag",
                })
            }
        }
    }
    Ok(spec)
}

fn decode_type(validated: &Validated<'_>, index: u32) -> Result<TypeSpec> {
    let (code, flags, start, len) = validated.type_entry(index)?;
    let spec = match code {
        0 => TypeSpec::Null,
        1 => TypeSpec::Bool,
        2 => TypeSpec::Int,
        3 => TypeSpec::Float,
        4 => TypeSpec::String,
        5 => TypeSpec::Duration,
        6 => TypeSpec::Bytes,
        7 => TypeSpec::Table {
            closed: flags & 1 != 0,
        },
        8 => {
            // CAND-R2-INF-DEC-03-R3-F2-R1-F1 (CRITICAL): reserve exactly the
            // member count, so the allocation matches the per-member slot
            // charge in `type_cost` (`check_decoded_budget`) one-for-one.
            // `len` is the type entry's aux-record count, and every aux
            // record of an enum is an `AUX_TYPE_ENUM_ITEM` (any other tag
            // errors below), so capacity == member count exactly. `len` is
            // bounded by the aux table (`check_types` refuses an out-of-range
            // aux range), so the reservation cannot exceed `max_aux` entries.
            let mut items = Vec::with_capacity(len as usize);
            let end = type_range_end(start, len, index)?;
            for offset in start..end {
                let (tag, value) = validated.aux(offset)?;
                if tag != crate::layout::AUX_TYPE_ENUM_ITEM {
                    return Err(Error::Type {
                        id: index,
                        reason: "unexpected aux record",
                    });
                }
                items.push(validated.string(value)?.to_string());
            }
            TypeSpec::Enum(items)
        }
        9 => TypeSpec::Secret,
        10 => TypeSpec::Any,
        11 => TypeSpec::Blob,
        _ => {
            return Err(Error::Type {
                id: index,
                reason: "unknown type code",
            })
        }
    };
    Ok(spec)
}

/// Decode only the provenance block (cheap metadata read).
///
/// Uses the default decode options (`DecodeOpts::default()`): the caller's
/// limits are NOT applied. Use `decode_provenance_with` when the image must
/// be refused under limits stricter than the defaults (R2-INF-DEC-03).
pub fn decode_provenance(bytes: &[u8]) -> Result<Option<Provenance>> {
    decode_provenance_with(bytes, DecodeOpts::default())
}

/// Decode only the provenance block (cheap metadata read) with explicit options.
///
/// The image is validated under `opts` exactly as `decode_with` validates
/// it, so a caller that decodes strictly can read provenance under the same
/// limits instead of silently falling back to the defaults (R2-INF-DEC-03).
/// The decoded-bytes budget is enforced here too, before any cloning
/// (R2-INF-DEC-03 rework 1).
///
/// Shared-pre-pass semantics (CAND-R2-INF-DEC-03-R3-F1-R1-L5): the budget
/// is enforced on the TOTAL decoded charge, not only on the record class
/// this accessor materialises. This accessor runs the shared
/// `check_decoded_budget` pre-pass, so an image whose extension tuples (or
/// any other class) push the total over the budget is refused here even
/// though this accessor never materialises those records. This is
/// fail-closed by design: the budget is defined on the total decoded form,
/// and one shared pre-pass enforces it for every caller.
/// Binding tuples are charged the same way (CAND-R2-INF-DEC-03-R3-F3-R1-L4):
/// an image whose binding table pushes the total over the budget is refused
/// here even though this accessor never materialises a binding tuple.
///
/// The returned provenance is redacted against the module's secrets
/// (R2-INF-VAL-03), on the default and the lenient path alike: a secret
/// literal in a provenance string is replaced by the `***SECRET***`
/// marker, the same marker `prepare` substitutes at encode time.
pub fn decode_provenance_with(bytes: &[u8], opts: DecodeOpts) -> Result<Option<Provenance>> {
    // One validation pass: `Validated::new` already runs the full wire check, so a
    // preceding `validate` would double the work on untrusted bytes.
    let validated = Validated::new(bytes, opts)?;
    // R2-INF-DEC-03 rework 1 (F2): charge the decoded-bytes budget here.
    // `Validated::new` runs `decode_validated` -- and thus
    // `check_decoded_budget` -- only as part of the canonical proof, so with
    // `verify_canonical: false` this accessor used to clone provenance
    // strings without limit. The call is unconditional, never relying on
    // the proof as the budget mechanism; it is pure and deterministic, so
    // on the default path it only repeats a cheap pre-pass next to the
    // proof's full materialisation + re-encode.
    check_decoded_budget(&validated)?;
    validated.provenance()
}

/// Decode only the annotations (cheap metadata read).
///
/// Uses the default decode options (`DecodeOpts::default()`): the caller's
/// limits are NOT applied. Use `decode_annotations_with` when the image must
/// be refused under limits stricter than the defaults (R2-INF-DEC-03).
pub fn decode_annotations(bytes: &[u8]) -> Result<Vec<Annotation>> {
    decode_annotations_with(bytes, DecodeOpts::default())
}

/// Decode only the annotations (cheap metadata read) with explicit options.
///
/// The image is validated under `opts` exactly as `decode_with` validates
/// it, so a caller that decodes strictly can read annotations under the same
/// limits instead of silently falling back to the defaults (R2-INF-DEC-03).
/// The decoded-bytes budget is enforced here too, before any cloning
/// (R2-INF-DEC-03 rework 1).
///
/// Shared-pre-pass semantics (CAND-R2-INF-DEC-03-R3-F1-R1-L5): the budget
/// is enforced on the TOTAL decoded charge, not only on the record class
/// this accessor materialises. This accessor runs the shared
/// `check_decoded_budget` pre-pass, so an image whose extension tuples (or
/// any other class) push the total over the budget is refused here even
/// though this accessor never materialises those records. This is
/// fail-closed by design: the budget is defined on the total decoded form,
/// and one shared pre-pass enforces it for every caller.
/// Binding tuples are charged the same way (CAND-R2-INF-DEC-03-R3-F3-R1-L4):
/// an image whose binding table pushes the total over the budget is refused
/// here even though this accessor never materialises a binding tuple.
pub fn decode_annotations_with(bytes: &[u8], opts: DecodeOpts) -> Result<Vec<Annotation>> {
    let validated = Validated::new(bytes, opts)?;
    // R2-INF-DEC-03 rework 1 (F1, HIGH): charge the decoded-bytes budget
    // here. `Validated::new` runs `decode_validated` -- and thus
    // `check_decoded_budget` -- only as part of the canonical proof, so with
    // `verify_canonical: false` this accessor used to clone annotation
    // strings without limit (500 x 16 KiB intents = 8,192,000 decoded bytes
    // under a 1 MiB budget). The call is unconditional, never relying on
    // the proof as the budget mechanism; it is pure and deterministic, so
    // on the default path it only repeats a cheap pre-pass next to the
    // proof's full materialisation + re-encode.
    check_decoded_budget(&validated)?;
    // R2-INF-DEC-03 rework 2 (F1): the budget now covers the structs, so
    // reserve exactly the validated count up front (as `decode_validated`
    // does) instead of growing the Vec one push at a time. The count is
    // bounded by `max_annotations`, which the validator already enforced.
    let mut out =
        Vec::with_capacity(validated.span(crate::layout::Section::Annotations).count as usize);
    for index in 0..validated.span(crate::layout::Section::Annotations).count {
        let (node, kind, a, b) = validated.annotation(index)?;
        let kind = match kind {
            ANN_KIND_INTENT => AnnotationKind::Intent(validated.string(a)?.to_string()),
            ANN_KIND_CONSTRAINT => AnnotationKind::Constraint {
                source: validated.string(a)?.to_string(),
                expr: NodeId(b),
            },
            // The validator accepts the immutable flag; the cheap accessor must
            // agree with the full decoder (`decode_validated` reads `a`).
            ANN_KIND_AI_IMMUTABLE => AnnotationKind::AiImmutable(a == 1),
            _ => {
                return Err(Error::Annotation {
                    id: index,
                    reason: "unknown annotation kind",
                })
            }
        };
        out.push(Annotation {
            node: NodeId(node),
            kind,
        });
    }
    Ok(out)
}

/// Decode provenance entries into a stable, sorted vector of owned pairs.
pub fn provenance_pairs(prov: &Provenance) -> Vec<(String, ProvValue)> {
    let mut pairs: Vec<(String, ProvValue)> = prov
        .entries
        .iter()
        .map(|entry: &ProvEntry| (entry.key.clone(), entry.value.clone()))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inf_l01_node_u32_accepts_in_range_rejects_above_u32_max() {
        assert_eq!(node_u32(0, 7).unwrap(), 0);
        assert_eq!(node_u32(u32::MAX as u64, 7).unwrap(), u32::MAX);
        for value in [u32::MAX as u64 + 1, u64::MAX] {
            let err = node_u32(value, 7).unwrap_err();
            assert_eq!(err.code(), "infinity/node");
            assert!(matches!(err, Error::Node { id: 7, .. }));
        }
    }

    #[test]
    fn inf_l01_node_range_end_rejects_overflow() {
        assert_eq!(node_range_end(0, 0, 7).unwrap(), 0);
        assert_eq!(node_range_end(100, 200, 7).unwrap(), 300);
        assert_eq!(node_range_end(0, u32::MAX, 7).unwrap(), u32::MAX);
        for (start, len) in [(u32::MAX, 1), (1, u32::MAX), (u32::MAX, u32::MAX)] {
            let err = node_range_end(start, len, 7).unwrap_err();
            assert_eq!(err.code(), "infinity/node");
            assert!(matches!(err, Error::Node { id: 7, .. }));
        }
    }

    #[test]
    fn inf_l01_type_range_end_rejects_overflow() {
        assert_eq!(type_range_end(10, 20, 3).unwrap(), 30);
        let err = type_range_end(u32::MAX, 1, 3).unwrap_err();
        assert_eq!(err.code(), "infinity/type");
        assert!(matches!(err, Error::Type { id: 3, .. }));
    }

    #[test]
    fn inf_l01_capacity_hint_caps_at_table_size() {
        assert_eq!(capacity_hint(0, 5), 0);
        assert_eq!(capacity_hint(3, 5), 3);
        assert_eq!(capacity_hint(5, 5), 5);
        assert_eq!(capacity_hint(6, 5), 5);
        assert_eq!(capacity_hint(u64::MAX, 5), 5);
        assert_eq!(capacity_hint(u64::MAX, 0), 0);
    }
}
