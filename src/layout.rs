//! Wire layout primitives: the fixed header, node records, section table and
//! the limits that bound untrusted input.
//!
//! Everything here is a pure description of bytes; the normative document is
//! `docs/spec/layout.md`, and `tests/doc_gate.rs` fails the build if constants
//! and prose drift apart.

// Field names mirror the wire header exactly; `docs/spec/layout.md` is the
// normative description of every byte.
#![allow(missing_docs)]

use crate::error::{Error, Result};
use crate::ir::{NodeId, ProvEntry};
use std::mem::size_of;

/// Magic at offset 0: `A I N F`.
pub const MAGIC: [u8; 4] = *b"AINF";
/// Stream frame magic: `A I N S`.
pub const STREAM_MAGIC: [u8; 4] = *b"AINS";
/// Major format version implemented by this crate.
pub const FORMAT_MAJOR: u16 = 1;
/// Minor format version implemented by this crate.
///
/// Format 1.2 is the second dialect bump (R2-INF-CANON-01 / INF-UNIT-03 §4.7):
/// `DIALECT_VERSION` 2 with the dialect-2 canonical-form rules
/// (`DIALECT_CANONICAL_TEXT`). A reader at 1.2 accepts 1.1 images
/// (see [`DIALECT_HASH_GOLDEN_1_1`]) and 1.0 images
/// (see [`DIALECT_HASH_GOLDEN_1_0`]) at the dialect gate; whether such an
/// image migrates by re-encoding depends on its class (see the
/// [`DIALECT_HASH_GOLDEN_1_1`] docs).
pub const FORMAT_MINOR: u16 = 2;
/// Fixed header size in bytes.
pub const HEADER_SIZE: usize = 224;
/// Fixed node record size in bytes.
pub const NODE_RECORD_SIZE: usize = 32;
/// Child index entry size.
pub const CHILD_SIZE: usize = 4;
/// Table field entry size: name string id + node id + two pad words.
pub const FIELD_SIZE: usize = 16;
/// Interpolation part entry size.
pub const PART_SIZE: usize = 8;
/// Edge entry size.
pub const EDGE_SIZE: usize = 8;
/// Blob index entry size.
pub const BLOB_ENTRY_SIZE: usize = 40;
/// Annotation entry size.
pub const ANNOTATION_SIZE: usize = 16;
/// Unit table entry size.
pub const UNIT_SIZE: usize = 8;
/// Type table entry size.
pub const TYPE_SIZE: usize = 16;
/// Aux record size.
pub const AUX_SIZE: usize = 8;
/// Numeric side-table entry size.
pub const NUM_SIZE: usize = 8;
/// Extension directory entry size.
pub const EXT_DIR_SIZE: usize = 16;
/// Provenance block fixed header size.
pub const PROV_HEADER_SIZE: usize = 96;
/// Provenance entry size.
pub const PROV_ENTRY_SIZE: usize = 16;
/// Secret table entry size.
pub const SECRET_ENTRY_SIZE: usize = 8;

// ---- aux record tags (wire contract) ----------------------------------
/// Constraint `min` bound; value is a `numbers` index.
pub const AUX_CONSTRAINT_MIN: u32 = 0;
/// Constraint `max` bound; value is a `numbers` index.
pub const AUX_CONSTRAINT_MAX: u32 = 1;
/// Constraint enum member; value is a string id.
pub const AUX_CONSTRAINT_ENUM_ITEM: u32 = 2;
/// Constraint regex pattern; value is a string id.
pub const AUX_CONSTRAINT_PATTERN: u32 = 3;
/// Custom constraint payload; value is a string id.
pub const AUX_CONSTRAINT_CUSTOM: u32 = 4;
/// Patch target path; value is a string id.
pub const AUX_PATCH_PATH: u32 = 10;
/// Patch value node; value is a node id.
pub const AUX_PATCH_VALUE: u32 = 11;
/// Patch rename destination; value is a string id.
pub const AUX_PATCH_RENAME_TO: u32 = 12;
/// Schema field `min` node.
pub const AUX_SCHEMA_MIN: u32 = 20;
/// Schema field `max` node.
pub const AUX_SCHEMA_MAX: u32 = 21;
/// Schema field `min_len` node.
pub const AUX_SCHEMA_MIN_LEN: u32 = 22;
/// Schema field `max_len` node.
pub const AUX_SCHEMA_MAX_LEN: u32 = 23;
/// Schema field `pattern` node.
pub const AUX_SCHEMA_PATTERN: u32 = 24;
/// Schema field `default` node.
pub const AUX_SCHEMA_DEFAULT: u32 = 25;
/// Schema field `deprecated` message; value is a string id.
pub const AUX_SCHEMA_DEPRECATED: u32 = 26;
/// Enum type member; value is a string id.
pub const AUX_TYPE_ENUM_ITEM: u32 = 30;
/// Table type closed flag; value is `0` or `1`.
pub const AUX_TYPE_TABLE: u32 = 31;

/// Constraint kind: `MinMax`.
pub const CONSTRAINT_KIND_MIN_MAX: u32 = 0;
/// Constraint kind: `Enum`.
pub const CONSTRAINT_KIND_ENUM: u32 = 1;
/// Constraint kind: `Pattern`.
pub const CONSTRAINT_KIND_PATTERN: u32 = 2;
/// Constraint kind: `Odd`.
pub const CONSTRAINT_KIND_ODD: u32 = 3;
/// Constraint kind: `Custom`.
pub const CONSTRAINT_KIND_CUSTOM: u32 = 4;

/// Patch kind: `Set`.
pub const PATCH_KIND_SET: u32 = 0;
/// Patch kind: `Remove`.
pub const PATCH_KIND_REMOVE: u32 = 1;
/// Patch kind: `Rename`.
pub const PATCH_KIND_RENAME: u32 = 2;

/// Annotation kind: `Intent`.
pub const ANN_KIND_INTENT: u32 = 0;
/// Annotation kind: `Constraint`.
pub const ANN_KIND_CONSTRAINT: u32 = 1;
/// Annotation kind: `AiImmutable`.
pub const ANN_KIND_AI_IMMUTABLE: u32 = 2;

/// Interpolation part: literal string; value is a string id.
pub const PART_LITERAL: u32 = 0;
/// Interpolation part: expression; value is a node id.
pub const PART_EXPR: u32 = 1;

/// Header flag: the image is in canonical form (self-declaration the reader
/// verifies).
pub const FLAG_CANONICAL: u16 = 1 << 0;
/// Header flag: an annotation table is present.
pub const FLAG_ANNOTATIONS: u16 = 1 << 1;
/// Header flag: a provenance block is present.
pub const FLAG_PROVENANCE: u16 = 1 << 2;
/// Header flag: an extension directory is present.
pub const FLAG_EXTENSIONS: u16 = 1 << 3;
/// Header flag: the module was reassembled from a stream.
pub const FLAG_STREAMED: u16 = 1 << 4;
/// Header flag: a secret table is present.
pub const FLAG_SECRETS: u16 = 1 << 5;
/// All flags this reader understands.
pub const FLAG_KNOWN_MASK: u16 = FLAG_CANONICAL
    | FLAG_ANNOTATIONS
    | FLAG_PROVENANCE
    | FLAG_EXTENSIONS
    | FLAG_STREAMED
    | FLAG_SECRETS;

/// Node flag bit 0 (meaning depends on kind).
pub const NODE_FLAG_0: u8 = 1 << 0;
/// Node flag bit 1.
pub const NODE_FLAG_1: u8 = 1 << 1;
/// Node flag bit 2.
pub const NODE_FLAG_2: u8 = 1 << 2;
/// Node flag bit 3.
pub const NODE_FLAG_3: u8 = 1 << 3;
/// Node flag bit 4.
pub const NODE_FLAG_4: u8 = 1 << 4;
/// Node flag bit 5.
pub const NODE_FLAG_5: u8 = 1 << 5;
/// Node flag bit 6.
pub const NODE_FLAG_6: u8 = 1 << 6;
/// All node flag bits (bit 7 is reserved and must be zero).
pub const NODE_FLAG_KNOWN: u8 =
    NODE_FLAG_0 | NODE_FLAG_1 | NODE_FLAG_2 | NODE_FLAG_3 | NODE_FLAG_4 | NODE_FLAG_5 | NODE_FLAG_6;

/// Number of sections in the canonical image.
pub const SECTION_COUNT: usize = 17;

/// Ordinal of a section in the canonical image. Sections appear in this exact
/// order, each starting at an 8-byte aligned offset with no gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Nodes = 0,
    Children = 1,
    Fields = 2,
    Parts = 3,
    Edges = 4,
    Strings = 5,
    Blobs = 6,
    Annotations = 7,
    Provenance = 8,
    Extensions = 9,
    Units = 10,
    Types = 11,
    Aux = 12,
    Numbers = 13,
    Secrets = 14,
    Hashes = 15,
    /// Module index (root id) and name bindings.
    Bindings = 16,
}

// The wire order is the discriminant order: `span()` indexes `Header::spans`
// with `as usize`, so a reordered or inserted variant would silently map one
// section's descriptor onto another. This assertion makes that a build failure.
const _: () = {
    let mut index = 0;
    while index < SECTION_COUNT {
        assert!(Section::ALL[index] as usize == index);
        index += 1;
    }
};

impl Section {
    pub const ALL: [Section; SECTION_COUNT] = [
        Section::Nodes,
        Section::Children,
        Section::Fields,
        Section::Parts,
        Section::Edges,
        Section::Strings,
        Section::Blobs,
        Section::Annotations,
        Section::Provenance,
        Section::Extensions,
        Section::Units,
        Section::Types,
        Section::Aux,
        Section::Numbers,
        Section::Secrets,
        Section::Hashes,
        Section::Bindings,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Section::Nodes => "nodes",
            Section::Children => "children",
            Section::Fields => "fields",
            Section::Parts => "parts",
            Section::Edges => "edges",
            Section::Strings => "strings",
            Section::Blobs => "blobs",
            Section::Annotations => "annotations",
            Section::Provenance => "provenance",
            Section::Extensions => "extensions",
            Section::Units => "units",
            Section::Types => "types",
            Section::Aux => "aux",
            Section::Numbers => "numbers",
            Section::Secrets => "secrets",
            Section::Hashes => "hashes",
            Section::Bindings => "bindings",
        }
    }
}

/// Round `value` up to the next multiple of 8.
///
/// Saturating: `u64::MAX` stays at the top of the range instead of wrapping to
/// a small number (or panicking in a debug build). A size that large is then
/// refused by the caller's bound check, which is the fail-closed direction.
pub const fn align8(value: u64) -> u64 {
    value.saturating_add(7) & !7
}

/// Canonical form of a float: `-0.0` becomes `+0.0`; every NaN becomes the
/// single quiet NaN `0x7ff8_0000_0000_0000`.
pub fn canonical_f64(value: f64) -> f64 {
    if value.is_nan() {
        f64::from_bits(CANONICAL_NAN_BITS)
    } else if value == 0.0 {
        0.0
    } else {
        value
    }
}

/// The one NaN bit pattern the format permits.
pub const CANONICAL_NAN_BITS: u64 = 0x7ff8_0000_0000_0000;

/// Parsed fixed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub major: u16,
    pub minor: u16,
    pub flags: u16,
    pub header_size: u16,
    pub content_hash: [u8; 32],
    pub dialect_hash: u64,
    pub total_size: u64,
    pub sections: [SectionSpan; SECTION_COUNT],
}

/// Offset and element count (or byte length) of one section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SectionSpan {
    pub offset: u32,
    pub count: u32,
}

impl SectionSpan {
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Byte length of the section body for a fixed-stride section.
    pub fn bytes(&self, stride: usize) -> u64 {
        self.count as u64 * stride as u64
    }
}

impl Header {
    pub fn span(&self, section: Section) -> SectionSpan {
        self.sections[section as usize]
    }

    pub fn span_mut(&mut self, section: Section) -> &mut SectionSpan {
        &mut self.sections[section as usize]
    }

    /// Parse and structurally check the fixed header.
    ///
    /// This checks the prefix, versions and flags only. Section ranges are
    /// validated by [`crate::validate::validate`], which owns the full invariants.
    pub fn parse(buf: &[u8]) -> Result<Header> {
        if buf.len() < 4 || buf[0..4] != MAGIC {
            return Err(Error::Magic);
        }
        if buf.len() < HEADER_SIZE {
            return Err(Error::HeaderTruncated);
        }
        let major = u16::from_le_bytes([buf[4], buf[5]]);
        let minor = u16::from_le_bytes([buf[6], buf[7]]);
        let flags = u16::from_le_bytes([buf[8], buf[9]]);
        let header_size = u16::from_le_bytes([buf[10], buf[11]]);
        if major != FORMAT_MAJOR {
            return Err(Error::VersionMajor(major));
        }
        if minor > FORMAT_MINOR {
            return Err(Error::VersionMinor(minor));
        }
        if header_size as usize != HEADER_SIZE {
            return Err(Error::HeaderSize(header_size));
        }
        if flags & !FLAG_KNOWN_MASK != 0 {
            return Err(Error::UnknownFlags(flags & !FLAG_KNOWN_MASK));
        }
        if read_u32(buf, 12)? != 0 {
            return Err(Error::ReservedNonZero {
                section: "header",
                offset: 12,
            });
        }
        let mut content_hash = [0u8; 32];
        content_hash.copy_from_slice(&buf[16..48]);
        let dialect_hash = read_u64(buf, 48)?;
        let total_size = read_u64(buf, 56)?;
        // `total_size` is a header field, so its coarse bounds are checked here:
        // an image can never be shorter than its header, and every section starts
        // 8-aligned, so the total is too. Section-by-section agreement is the
        // validator's job.
        if total_size < HEADER_SIZE as u64 || total_size % 8 != 0 {
            return Err(Error::Offset {
                section: "total-size",
                offset: total_size,
            });
        }
        let mut sections = [SectionSpan::default(); SECTION_COUNT];
        for (index, span) in sections.iter_mut().enumerate() {
            let base = 64 + index * 8;
            span.offset = read_u32(buf, base)?;
            span.count = read_u32(buf, base + 4)?;
        }
        let reserved_start = 64 + SECTION_COUNT * 8;
        if let Some(position) = (reserved_start..HEADER_SIZE).find(|offset| buf[*offset] != 0) {
            return Err(Error::ReservedNonZero {
                section: "header",
                offset: position as u64,
            });
        }
        Ok(Header {
            major,
            minor,
            flags,
            header_size,
            content_hash,
            dialect_hash,
            total_size,
            sections,
        })
    }

    /// Serialize this header, returning an error when `out` is too short.
    ///
    /// Prefer this over [`Header::write`] in code that accepts a caller-owned
    /// buffer: the failure is a value, not a panic.
    pub fn try_write(&self, out: &mut [u8]) -> crate::Result<()> {
        if out.len() < HEADER_SIZE {
            // A short output buffer is the caller's argument fault, not an
            // encoding fault in the module.
            return Err(crate::Error::InvalidArgument(
                "header buffer is shorter than 224 bytes",
            ));
        }
        self.write(out);
        Ok(())
    }

    /// Serialize this header into the first [`HEADER_SIZE`] bytes of `out`.
    ///
    /// # Panics
    ///
    /// Panics when `out` is shorter than [`HEADER_SIZE`]. Use
    /// [`Header::try_write`] for a fallible form.
    pub fn write(&self, out: &mut [u8]) {
        // Enforced in release too: a short output buffer is a caller bug, not a
        // debug-only precondition. The audit in `tests/redteam_battery.rs`
        // refuses any debug-only security branch.
        assert!(out.len() >= HEADER_SIZE, "header buffer is too short");
        out[0..4].copy_from_slice(&MAGIC);
        out[4..6].copy_from_slice(&self.major.to_le_bytes());
        out[6..8].copy_from_slice(&self.minor.to_le_bytes());
        out[8..10].copy_from_slice(&self.flags.to_le_bytes());
        out[10..12].copy_from_slice(&self.header_size.to_le_bytes());
        out[12..16].copy_from_slice(&0u32.to_le_bytes());
        out[16..48].copy_from_slice(&self.content_hash);
        out[48..56].copy_from_slice(&self.dialect_hash.to_le_bytes());
        out[56..64].copy_from_slice(&self.total_size.to_le_bytes());
        for (index, span) in self.sections.iter().enumerate() {
            let base = 64 + index * 8;
            out[base..base + 4].copy_from_slice(&span.offset.to_le_bytes());
            out[base + 4..base + 8].copy_from_slice(&span.count.to_le_bytes());
        }
        // The reserved tail is part of the image and `parse` refuses a non-zero
        // byte there, so it is written, not inherited from the caller's buffer
        // (which may hold anything, including bytes from a previous secret).
        out[64 + SECTION_COUNT * 8..HEADER_SIZE].fill(0);
    }
}

/// Shared encode/decode limits, applied at encode and to every untrusted buffer.
///
/// Defaults are generous for real modules (millions of nodes) and tight
/// enough that a hostile [`HEADER_SIZE`]-byte buffer cannot make a reader
/// allocate gigabytes. Every field is a hard ceiling; `0` is rejected by
/// [`Limits::check`] (there is no unlimited mode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_nodes: u32,
    pub max_edges: u32,
    pub max_children: u32,
    pub max_fields: u32,
    pub max_parts: u32,
    pub max_strings: u32,
    pub max_string_bytes: u32,
    pub max_blobs: u32,
    pub max_blob_bytes: u32,
    pub max_annotations: u32,
    pub max_units: u32,
    pub max_types: u32,
    pub max_aux: u32,
    pub max_numbers: u32,
    pub max_secrets: u32,
    pub max_secret_bytes: u32,
    pub max_extensions: u32,
    /// Aggregate cap on extension payload bytes (R2-INF-LAY-01): the sum of
    /// every extension payload length in the image. Default 64 MiB, strict
    /// 1 MiB -- the same order as the other heap byte ceilings
    /// (`max_string_bytes` 64 MiB / 1 MiB); a single payload may use the
    /// whole budget, so this still binds the split-dodge (many small
    /// payloads summing past it).
    pub max_extension_bytes: u32,
    /// Per-entry cap on one extension payload's bytes (R2-INF-LAY-01).
    /// Default 64 MiB, strict 1 MiB, mirroring `max_string_bytes` /
    /// `max_blob_bytes` strict exactly.
    pub max_extension_payload_bytes: u32,
    /// Provenance block bytes (the section count is a byte length, not an
    /// entry count).
    pub max_prov_bytes: u32,
    pub max_prov_entries: u32,
    /// Provenance hash-table entries.
    pub max_hashes: u32,
    /// Binding entries (the table carries a root word, then name/node pairs).
    pub max_bindings: u32,
    pub max_total_bytes: u64,
    /// Cap on the bytes `decode_validated` may materialise as owned data
    /// (INF-01): every string, blob payload, secret, extension payload,
    /// provenance string, annotation string, binding name, table field name
    /// and type-enum member the decoder clones, charged per use, plus one
    /// `Annotation` struct per annotation, one `ProvEntry` struct per
    /// provenance entry (R2-INF-DEC-03 rework 2, F1), one `(u64, Vec<u8>)`
    /// tuple per extension (CAND-R2-INF-DEC-03-R3-F1), one `(String, NodeId)`
    /// tuple per table or schema-table field (CAND-R2-INF-DEC-03-R3-F2), one
    /// `NodeId` per array child (CAND-R2-INF-DEC-03-R3-F2-CHILDREN), one
    /// `InterpPart` per Interpolate part (CAND-R2-INF-DEC-03-R3-F2-PARTS), the
    /// `String` slot of each constraint enum item
    /// (CAND-R2-INF-DEC-03-R3-F1-R1-F1), one `String` slot per type-enum member
    /// per referencing `SchemaField`
    /// (CAND-R2-INF-DEC-03-R3-F2-R1-F1), and one `(&str, NodeId)` tuple plus one
    /// `(String, NodeId)` tuple per binding (charged at their `size_of`,
    /// CAND-R2-INF-DEC-03-R3-F3): a record with no string payload still
    /// allocates a full struct or tuple on push — a string referenced by N
    /// nodes is charged N times, a type-enum member is charged once per
    /// `SchemaField` that names the type (R2-INF-DEC-01), and each constraint
    /// enum item charges one `String` slot.
    /// The check runs before any cloning, so decoded output is bounded by this
    /// ceiling plus the node arena (`max_nodes` entries), never by a
    /// multiple of the input size. `validate_with(verify_canonical:false)`
    /// (no materialisation) and the zero-copy view accessors are unaffected;
    /// default `validate()` and `InfinityView::new` run the canonical proof,
    /// whose decode leg is bounded by `max_decoded_bytes`.
    /// `encode_with_limits`/`encode`/`encode_into_with_limits`/`encode_into_with`/`encode_into` refuse what the same-profile decoder
    /// refuses on `max_decoded_bytes`: the encode side charges the same
    /// decoded budget over the charged slots (`check_prepared_decoded_budget`,
    /// CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image the encoder returns
    /// under the default `EncodeOpts` (`mark_canonical: true` and
    /// `write_hash: true`) decodes under `decode_with` with the same `limits`.
    pub max_decoded_bytes: u64,
    pub max_depth: u32,
    /// Cap on the bytes `Validated::new` may transiently allocate while
    /// structurally validating one image (INF-06): the aux-used bitmap, the
    /// type-table entries held for the canonical-order comparison, the
    /// per-node tag scratch, the derived edge set, one node's children
    /// scratch, the reachability bitmap/stack/roots, the bindings table, and
    /// the three Kahn passes (incoming counts, depths, queues) and their
    /// annotation-expression CSR arrays (24 bytes per node + 12 per
    /// annotation). The bound is computed from the header counts before
    /// any of them is allocated (`validate::validate_working_bytes`) and
    /// the image is refused with `infinity/limit` (`"working bytes"`)
    /// when the sum exceeds this ceiling, so the validator's own
    /// transient is predictable: a max-shape image at default ceilings
    /// (4M nodes, 16M edges) bounds near 388 MiB against the 512 MiB
    /// default, and the strict profile's 8 MiB equals its `max_total_bytes`.
    /// Two things are deliberately NOT in this
    /// budget. The provenance materialisation inside validation is bounded
    /// separately by the projection guard in `check_provenance`, whose
    /// ceiling is this same budget, so it can never push the peak past it.
    /// And the canonical proof (`verify_canonical`) decodes and re-encodes
    /// after the structural checks: its decode leg is bounded by
    /// `max_decoded_bytes` plus the node arena, and its encode leg builds a
    /// second image of about the input size, so `validate_canonical` costs
    /// more than this budget by design — the budget bounds the validator,
    /// not the proof.
    pub max_working_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_nodes: 1 << 22,
            max_edges: 1 << 24,
            max_children: 1 << 24,
            max_fields: 1 << 24,
            max_parts: 1 << 22,
            max_strings: 1 << 22,
            max_string_bytes: 64 << 20,
            max_blobs: 1 << 20,
            max_blob_bytes: 512 << 20,
            max_annotations: 1 << 22,
            max_units: 1 << 16,
            max_types: 1 << 20,
            max_aux: 1 << 24,
            max_numbers: 1 << 24,
            max_secrets: 1 << 20,
            max_secret_bytes: 16 << 20,
            max_extensions: 1 << 16,
            max_extension_bytes: 64 << 20,
            max_extension_payload_bytes: 64 << 20,
            max_prov_bytes: 64 << 10,
            max_prov_entries: 1 << 16,
            max_hashes: 1 << 20,
            max_bindings: 1 << 20,
            max_total_bytes: 1 << 30,
            max_decoded_bytes: 256 << 20,
            max_depth: 4096,
            max_working_bytes: 512 << 20,
        }
    }
}

impl Limits {
    /// A tight profile for tests and adversarial surfaces.
    pub fn strict() -> Self {
        Self {
            max_nodes: 4096,
            max_edges: 16384,
            max_children: 16384,
            max_fields: 16384,
            max_parts: 4096,
            max_strings: 4096,
            max_string_bytes: 1 << 20,
            max_blobs: 256,
            max_blob_bytes: 1 << 20,
            max_annotations: 4096,
            max_units: 1024,
            max_types: 1024,
            max_aux: 16384,
            max_numbers: 16384,
            max_secrets: 256,
            max_secret_bytes: 1 << 16,
            max_extensions: 64,
            max_extension_bytes: 1 << 20,
            max_extension_payload_bytes: 1 << 20,
            max_prov_bytes: 16 << 10,
            max_prov_entries: 256,
            max_hashes: 4096,
            max_bindings: 4096,
            max_total_bytes: 8 << 20,
            max_decoded_bytes: 1 << 20,
            max_depth: 128,
            max_working_bytes: 8 << 20,
        }
    }

    /// Reject a limits value whose ceiling would disable it.
    ///
    /// Every field is covered: a zero anywhere is an argument error, not a
    /// "limit" the reader discovers later as `infinity/limit` on the first
    /// hostile input. The message names the field so a caller can fix it.
    pub fn check(&self) -> Result<()> {
        let ceilings: [(&'static str, u64); 27] = [
            ("max_nodes", self.max_nodes as u64),
            ("max_edges", self.max_edges as u64),
            ("max_children", self.max_children as u64),
            ("max_fields", self.max_fields as u64),
            ("max_parts", self.max_parts as u64),
            ("max_strings", self.max_strings as u64),
            ("max_string_bytes", self.max_string_bytes as u64),
            ("max_blobs", self.max_blobs as u64),
            ("max_blob_bytes", self.max_blob_bytes as u64),
            ("max_annotations", self.max_annotations as u64),
            ("max_units", self.max_units as u64),
            ("max_types", self.max_types as u64),
            ("max_aux", self.max_aux as u64),
            ("max_numbers", self.max_numbers as u64),
            ("max_secrets", self.max_secrets as u64),
            ("max_secret_bytes", self.max_secret_bytes as u64),
            ("max_extensions", self.max_extensions as u64),
            ("max_extension_bytes", self.max_extension_bytes as u64),
            (
                "max_extension_payload_bytes",
                self.max_extension_payload_bytes as u64,
            ),
            ("max_prov_bytes", self.max_prov_bytes as u64),
            ("max_prov_entries", self.max_prov_entries as u64),
            ("max_hashes", self.max_hashes as u64),
            ("max_bindings", self.max_bindings as u64),
            ("max_total_bytes", self.max_total_bytes),
            ("max_decoded_bytes", self.max_decoded_bytes),
            ("max_depth", self.max_depth as u64),
            ("max_working_bytes", self.max_working_bytes),
        ];
        for (name, value) in ceilings {
            if value == 0 {
                return Err(Error::InvalidArgument(match name {
                    "max_nodes" => "max_nodes must be non-zero",
                    "max_edges" => "max_edges must be non-zero",
                    "max_children" => "max_children must be non-zero",
                    "max_fields" => "max_fields must be non-zero",
                    "max_parts" => "max_parts must be non-zero",
                    "max_strings" => "max_strings must be non-zero",
                    "max_string_bytes" => "max_string_bytes must be non-zero",
                    "max_blobs" => "max_blobs must be non-zero",
                    "max_blob_bytes" => "max_blob_bytes must be non-zero",
                    "max_annotations" => "max_annotations must be non-zero",
                    "max_units" => "max_units must be non-zero",
                    "max_types" => "max_types must be non-zero",
                    "max_aux" => "max_aux must be non-zero",
                    "max_numbers" => "max_numbers must be non-zero",
                    "max_secrets" => "max_secrets must be non-zero",
                    "max_secret_bytes" => "max_secret_bytes must be non-zero",
                    "max_extensions" => "max_extensions must be non-zero",
                    "max_extension_bytes" => "max_extension_bytes must be non-zero",
                    "max_extension_payload_bytes" => "max_extension_payload_bytes must be non-zero",
                    "max_prov_bytes" => "max_prov_bytes must be non-zero",
                    "max_prov_entries" => "max_prov_entries must be non-zero",
                    "max_hashes" => "max_hashes must be non-zero",
                    "max_bindings" => "max_bindings must be non-zero",
                    "max_total_bytes" => "max_total_bytes must be non-zero",
                    "max_decoded_bytes" => "max_decoded_bytes must be non-zero",
                    "max_working_bytes" => "max_working_bytes must be non-zero",
                    _ => "max_depth must be non-zero",
                }));
            }
        }
        Ok(())
    }
}

/// Conservative bound on the transient bytes structural validation of an
/// image with these header counts allocates (INF-06).
///
/// The single implementation of the bound `validate_working_bytes`
/// (`src/validate.rs`) enforces and the encoder checks before emission
/// (R2-INF-ENC-02): the two paths must agree exactly, or the encoder
/// would emit images the validator refuses on `infinity/limit` (kind
/// `"working bytes"`) -- or refuse images the validator accepts. The
/// per-term rationale lives on `validate_working_bytes`; the terms here
/// are transcribed from it verbatim (aux bitmap, `check_types`,
/// `check_nodes` tag scratch, `check_edges` derived set, one node's
/// children scratch, reachability bitmap/stack/roots, `bindings()`,
/// the three Kahn passes, the annotation-expression CSR arrays, the
/// provenance entries `Vec`, and the 64 KiB fixed allowance).
///
/// `bindings` is the bindings SECTION count, root entry included -- the
/// wire always writes the root entry first, so the span count is
/// `bindings.len() + 1`. `prov_bytes` is the provenance section's byte
/// length, not its entry count. All arithmetic is `u64` saturating:
/// counts are `u32` and every term is a small multiple of a count, so
/// the sum cannot wrap -- a hostile header can only make the bound
/// larger, which fails closed.
/// Header counts the working-bytes bound reads (INF-06).
///
/// One struct, not nine arguments: the nine counts travel together from
/// both call sites (the validator reads them off the header, the encoder
/// off the prepared tables), and nine parameters trips clippy's
/// argument cap. `bindings` is the bindings SECTION count, root entry
/// included; `prov_bytes` is the provenance section's byte length, not
/// its entry count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WorkingBytesCounts {
    pub nodes: u64,
    pub children: u64,
    pub fields: u64,
    pub parts: u64,
    pub edges: u64,
    pub aux: u64,
    pub bindings: u64,
    pub annotations: u64,
    pub prov_bytes: u64,
}

pub(crate) fn working_bytes_bound(counts: WorkingBytesCounts) -> u64 {
    let WorkingBytesCounts {
        nodes,
        children,
        fields,
        parts,
        edges,
        aux,
        bindings,
        annotations,
        prov_bytes,
    } = counts;
    let mut bound: u64 = 0;
    bound = bound.saturating_add(aux);
    bound = bound.saturating_add(aux.saturating_mul(8).saturating_mul(2));
    bound = bound.saturating_add(aux.saturating_mul(4));
    bound = bound.saturating_add(edges.saturating_mul(8));
    let widest_table = children.max(fields).max(parts).max(aux);
    bound = bound.saturating_add(widest_table.saturating_mul(4).saturating_add(8));
    bound = bound.saturating_add(nodes);
    bound = bound.saturating_add(nodes.saturating_mul(4));
    bound = bound.saturating_add(
        1u64.saturating_add(bindings)
            .saturating_add(annotations.saturating_mul(2))
            .saturating_mul(4),
    );
    bound = bound.saturating_add(bindings.saturating_mul(size_of::<(&str, NodeId)>() as u64));
    bound = bound.saturating_add(nodes.saturating_mul(4).saturating_mul(2));
    bound = bound.saturating_add(nodes.saturating_mul(4).saturating_mul(3));
    bound = bound.saturating_add(
        nodes
            .saturating_mul(24)
            .saturating_add(annotations.saturating_mul(12)),
    );
    bound = bound.saturating_add(prov_bytes / 16 * size_of::<ProvEntry>() as u64);
    bound = bound.saturating_add(64 << 10);
    bound
}

/// Decode options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeOpts {
    pub limits: Limits,
    /// Verify the stored content hash (always recommended; only tests that
    /// intentionally mutate bytes turn it off).
    pub verify_hash: bool,
    /// Prove that the image is exactly the canonical encoding of its own
    /// content. This is unconditional: an unflagged image fails, because the
    /// canonical encoding of its content carries the canonical flag.
    /// On by default (INF-02): every untrusted-input entry point (`decode`,
    /// `validate`, `decode_provenance`, `decode_annotations`,
    /// `content_hash`, and the `_with` variants of each, which apply the
    /// caller's `DecodeOpts` instead of the defaults) proves canonicality,
    /// so a structurally valid image
    /// carrying slack (unreferenced strings/blobs/types) or a false
    /// `FLAG_CANONICAL` is refused with `infinity/not-canonical` instead of
    /// being silently accepted and re-addressed on re-encode. Trusted or
    /// migration paths that must accept slack set this to `false`
    /// explicitly (`DecodeOpts { verify_canonical: false, .. }`) — the
    /// opt-out is deliberate and auditable. The proof re-encodes once inside
    /// validation; the re-encoded image itself is bounded by
    /// `Limits::max_total_bytes` (INF-01), but the proof's annotation-key
    /// work is bounded separately: retained tie-break parts are capped
    /// incrementally at `MAX_ANNOTATION_KEY_BYTES` (64 MiB) and the
    /// ordering pass's work at `MAX_KEY_WORK_BYTES` (80 MiB) (rework 5
    /// finding #1) -- so a ~1 MiB image can still spend up to ~64 MiB of
    /// parts and ~80 MiB of key work during the proof, and
    /// `max_decoded_bytes` alone does not bound the proof.
    pub verify_canonical: bool,
}

impl Default for DecodeOpts {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            verify_hash: true,
            // Canonicality is proven by default (INF-02): the default path
            // is the untrusted-input path. `paranoid()` differs only by
            // using the strict limits.
            verify_canonical: true,
        }
    }
}

impl DecodeOpts {
    /// Everything on, with strict limits: the profile for untrusted network
    /// input. `DecodeOpts::default()` also proves canonicality (INF-02);
    /// `paranoid()` adds the tight `Limits::strict()` ceilings.
    pub fn paranoid() -> Self {
        Self {
            limits: Limits::strict(),
            verify_hash: true,
            verify_canonical: true,
        }
    }
}

/// Encode options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOpts {
    /// Store the full 32-byte Blake3 content hash.
    pub write_hash: bool,
    /// Mark the image canonical (the encoder always writes canonical form).
    pub mark_canonical: bool,
    /// Preserve the `streamed` flag when re-encoding a reassembled module.
    pub streamed: bool,
    /// Drop nodes unreachable from the module roots instead of refusing them.
    ///
    /// Default `false`: `encode()` fails closed on an unreachable node
    /// (`infinity/node`, reason `unreachable node`), because a silently
    /// dropped node — above all a secret — is data loss the caller never
    /// sees. Only the paths that replace a subtree without compacting the
    /// arena opt in: the stream-delta re-encodes (a delta leaves the
    /// replaced subtree orphaned on purpose) and the merge canonicalize
    /// step (it keeps only the selected subtree). Every other caller gets
    /// the refusal and must either remove the orphan or opt in explicitly.
    pub drop_unreachable: bool,
}

impl Default for EncodeOpts {
    fn default() -> Self {
        Self {
            write_hash: true,
            mark_canonical: true,
            streamed: false,
            drop_unreachable: false,
        }
    }
}

/// Metadata describing a validated image, returned by `validate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub flags: u16,
    pub major: u16,
    pub minor: u16,
    pub dialect_hash: u64,
    pub content_hash: [u8; 32],
    pub total_size: u64,
    pub nodes: u32,
    pub edges: u32,
    pub strings: u32,
    pub string_bytes: u32,
    pub blobs: u32,
    pub blob_bytes: u32,
    pub annotations: u32,
    pub units: u32,
    pub types: u32,
    pub secrets: u32,
    pub extensions: u32,
}

impl Meta {
    pub fn has_annotations(&self) -> bool {
        self.annotations > 0
    }

    pub fn has_provenance(&self) -> bool {
        self.flags & FLAG_PROVENANCE != 0
    }
}

/// Read a little-endian `u32`, mapping short input to a truncation error.
pub fn read_u32(buf: &[u8], offset: usize) -> Result<u32> {
    // A caller-supplied offset can be `usize::MAX`; `offset + 4` would wrap (or
    // panic in a debug build) instead of reporting a truncated buffer.
    let end = offset.checked_add(4).ok_or(Error::Offset {
        section: "read",
        offset: offset as u64,
    })?;
    if end > buf.len() {
        return Err(Error::Truncated {
            needed: end as u64,
            found: buf.len() as u64,
        });
    }
    Ok(u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]))
}

/// Read a little-endian `u64`, mapping short input to a truncation error.
pub fn read_u64(buf: &[u8], offset: usize) -> Result<u64> {
    let end = offset.checked_add(8).ok_or(Error::Offset {
        section: "read",
        offset: offset as u64,
    })?;
    if end > buf.len() {
        return Err(Error::Truncated {
            needed: end as u64,
            found: buf.len() as u64,
        });
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&buf[offset..end]);
    Ok(u64::from_le_bytes(bytes))
}

/// Write helpers used by the encoder.
pub fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Pad `out` with zero bytes to the next 8-byte boundary.
pub fn pad8(out: &mut Vec<u8>) {
    while out.len() % 8 != 0 {
        out.push(0);
    }
}

/// The dialect this build implements: a hash over the format major, the
/// dialect version, and the semantic tables (node kinds, aux tags, unit
/// discriminants) plus the canonical-form rules.
///
/// A new kind is a dialect change: bump this, the preimage text below and the
/// golden hash together, and treat the wire format as a new minor version.
pub const NODE_KIND_MAX: u8 = 24;

/// Aux tag values the dialect defines, in the order the preimage lists them.
///
/// The decoder validates every aux tag against this vocabulary; the preimage
/// text and the golden hash are pinned to it by
/// `tests/marathon_layout_tests.rs`, so adding a tag without updating the
/// dialect fails the build's test gate instead of shipping quietly.
pub const AUX_TAGS: &[u32] = &[
    0, 1, 2, 3, 4, 10, 11, 12, 20, 21, 22, 23, 24, 25, 26, 30, 31,
];

/// The node-kind fragment of the dialect preimage.
pub const DIALECT_KINDS_TEXT: &str = "node-kinds:0..=24";

/// The aux-tag fragment of the dialect preimage.
pub const DIALECT_AUX_TAGS_TEXT: &str = "aux-tags:0,1,2,3,4,10,11,12,20,21,22,23,24,25,26,30,31";

/// The built-in unit-name fragment of the dialect preimage.
///
/// Lists every built-in unit's spelling by discriminant (`UnitTag::name`,
/// §5.2 of the layout spec), in discriminant order. The dialect hash
/// covers it, so renaming a built-in — or adding an alias that changes
/// which named units are accepted and what the projections emit — changes
/// the dialect instead of shipping silently (R2-INF-CANON-01 dialect-bump
/// follow-up F5). The fragment is a frozen descriptor like
/// [`DIALECT_KINDS_TEXT`]: any change is a dialect bump, never a silent
/// edit. Pinned verbatim by `tests/dialect_version_tests.rs` and by the
/// spec-table comparison in `tests/doc_gate.rs`.
pub const DIALECT_UNIT_NAMES_TEXT: &str = "units:0=nanoseconds;1=microseconds;2=milliseconds;3=seconds;4=minutes;5=hours;6=days;7=weeks;8=bytes;9=kibibytes;10=mebibytes;11=gibibytes;12=tebibytes;13=pebibytes;14=exbibytes;15=kilobytes;16=megabytes;17=gigabytes;18=terabytes;19=per-second;20=per-minute;21=per-hour;22=requests-per-second;23=requests-per-minute;24=requests-per-hour;25=percent;26=hertz;27=kilohertz;28=megahertz;29=gigahertz;30=terahertz;31=bits;32=kilobits;33=megabits;34=gigabits;35=bits-per-second;36=kilobits-per-second;37=megabits-per-second;38=gigabits-per-second;39=megabytes-per-second;40=tokens;41=kilo-tokens;42=mega-tokens;43=tokens-per-second;44=flops;45=teraflops;46=petaflops;47=pascal;48=bar;49=psi;50=volts;51=amperes;52=watts;53=joules;54=kilowatt-hours;55=newtons;56=degrees;57=radians;58=rpm;59=meters;60=kilometers;61=kilograms;62=grams;63=kelvin;64=celsius;65=fahrenheit;66=decibel";

/// The dialect version this build implements: the version of the canonical-form
/// rules covered by the dialect hash.
///
/// A hash-affecting canonical-form change bumps this (and `FORMAT_MINOR` with
/// it) — never in a patch release (INF-03). The wire minor is a header field,
/// not a hash input, so a minor bump no longer re-addresses every stored image
/// the way R2-VER-03 proved a naive bump would.
pub const DIALECT_VERSION: u64 = 2;

/// The canonical-form rules the dialect hash covers, as a frozen descriptor.
///
/// Each clause names a rule as implemented by `canonical::prepare` at dialect
/// version 2: roots are numbered in content order, bindings by name, tied
/// subjects are ordered by the framed (injective) render plus the
/// length-prefixed redacted annotation parts plus the subtree-annotation
/// digest plus the sharing-structure digest, no path carries more than 128
/// annotation edges, enum members are sorted before interning, and blob
/// table entries are keyed by `(hash, size, payload presence)` with the
/// declared size for a payload-less entry, sorted by `(hash, size)`,
/// adjacent byte-identical emitted records merged, and equal sort sizes
/// keeping the canonical first-occurrence order (R2-INF-ENC-01 rework 2).
/// Change any of these and the dialect version must move with it: update this
/// text, bump [`DIALECT_VERSION`], and record the re-addressing event in the
/// changelog.
pub const DIALECT_CANONICAL_TEXT: &str = "canonical:2;roots-content-order;bindings-by-name;ties-framed-render+length-prefixed-redacted-annotation-parts+subtree-annotation-digest+sharing-structure-digest;annotation-depth-max-128;enum-members-sorted;blob-key-hash+size+payload-presence;blob-sort-hash+size;blob-merge-adjacent-identical-records;blob-ties-first-occurrence";

/// The dialect hash every image carries at this format version.
///
/// Pinned by a test: changing the value changes every image, so it is a format
/// decision with a version bump, never a side effect of an edit.
pub const DIALECT_HASH_GOLDEN: u64 = 0x680a_e891_0dd6_d098;

/// The dialect hash format 1.0 images carry: the golden value before the
/// dialect was versioned (INF-03 / BND-F1 / R2-VER-03).
///
/// The 1.0 preimage baked `FORMAT_MINOR` (0) into the hash, so every stored
/// 1.0 image carries this value. It stays accepted by [`is_accepted_dialect`]
/// so a store full of 1.0 images keeps loading under a 1.2 decoder; a 1.0
/// image is valid but not canonical under 1.2, and migrates by re-encoding,
/// except the five no-migration classes documented on
/// [`DIALECT_HASH_GOLDEN_1_1`], which apply to 1.0 images as well.
/// Remove this acceptance only at a future major version, never silently.
pub const DIALECT_HASH_GOLDEN_1_0: u64 = 0x7782_d0ea_5e28_b75d;

/// The dialect hash format 1.1 images carry: the golden value before the
/// dialect-2 bump (R2-INF-CANON-01 / INF-UNIT-03 §4.7).
///
/// The 1.1 preimage baked dialect version 1 plus the dialect-1
/// canonical-form text into the hash. It stays accepted by
/// [`is_accepted_dialect`] so a store full of 1.1 images keeps loading
/// under a 1.2 decoder; a 1.1 image is valid but not canonical under 1.2,
/// and migrates by lenient decode followed by re-encoding -- except five
/// classes that have no migration path. All five classes require editing
/// the source -- a plain rebuild fails, because the current encoder
/// refuses each of these shapes too: (1) interleaved annotation chains
/// over 128 edges, refused by both decode modes with `Error::Limit {
/// kind: "annotation depth" }` (the depth sweep runs before the canonical
/// proof, so legacy acceptance cannot resurrect them; shorten the chain
/// to 128 edges or fewer); (2) images with a named unit that spells a
/// built-in name, refused by the wire validator as `infinity/unit-ref`
/// (INF-UNIT-03 §4.7; rename the unit); (3) images whose annotation
/// `Constraint { expr }` closes a cycle with the content graph, refused
/// by both decode modes with `Error::Cycle` (`infinity/cycle`; remove or
/// re-point the annotation); (4) images whose combined
/// content-plus-annotation depth is over 4096, refused by both decode
/// modes with `Error::Depth` (`infinity/depth`; shorten the chain, move
/// the annotation to a shallower subject, or move the secret locator out
/// of the deepest node; an image at exactly 4096 whose re-encode grows a
/// promoted secret child is in the same class); (5) images whose annotation
/// key work exceeds 80 MiB, refused by both decode modes with `Error::Limit {
/// kind: "annotation key work" }` (`infinity/limit`; consolidate or remove
/// constraint annotations, or reduce the number of tied subjects, then rebuild).
/// Legacy acceptance only passes the dialect gate;
/// the decoder's own checks still apply. Remove this acceptance only at
/// a future major version, never silently.
pub const DIALECT_HASH_GOLDEN_1_1: u64 = 0x23f9_4360_a471_a63e;

/// Dialect identity: format major plus the dialect version plus the semantic
/// tables (unit discriminants and names, node kinds, aux tags) plus the
/// canonical-form rules. Stored in every header so a peer can refuse a module
/// produced by an incompatible build before parsing a single record.
///
/// The wire minor is deliberately NOT an input: a minor bump must not
/// re-address stored images (R2-VER-03 — the minor-acceptance branch in
/// `Header::parse` was dead exactly because the hash covered the minor).
/// A hash-affecting canonical-form change moves [`DIALECT_VERSION`] instead.
pub fn dialect_hash() -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"active-infinity/dialect");
    hasher.update(&FORMAT_MAJOR.to_le_bytes());
    hasher.update(&DIALECT_VERSION.to_le_bytes());
    hasher.update(&crate::unit::UNIT_MAX_BUILTIN.to_le_bytes());
    hasher.update(DIALECT_UNIT_NAMES_TEXT.as_bytes());
    hasher.update(DIALECT_KINDS_TEXT.as_bytes());
    hasher.update(DIALECT_AUX_TAGS_TEXT.as_bytes());
    hasher.update(DIALECT_CANONICAL_TEXT.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(bytes)
}

/// The format-1.0 dialect hash, recomputed from the frozen 1.0 preimage
/// (major, minor 0, unit limit, kind and aux tables) — not a literal, so the
/// preimage and the pinned golden cannot drift apart silently. Pinned by a
/// test against [`DIALECT_HASH_GOLDEN_1_0`].
pub fn dialect_hash_1_0() -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"active-infinity/dialect");
    hasher.update(&FORMAT_MAJOR.to_le_bytes());
    hasher.update(&0u16.to_le_bytes());
    hasher.update(&crate::unit::UNIT_MAX_BUILTIN.to_le_bytes());
    hasher.update(DIALECT_KINDS_TEXT.as_bytes());
    hasher.update(DIALECT_AUX_TAGS_TEXT.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(bytes)
}

/// Whether a stored dialect hash is one this build accepts: the current
/// dialect, or the legacy 1.1 dialect (the migration acceptance — see
/// [`DIALECT_HASH_GOLDEN_1_1`]), or the legacy 1.0 dialect (see
/// [`DIALECT_HASH_GOLDEN_1_0`]). The image and stream paths must both use
/// this one predicate, or they diverge again (R2-VER-03).
pub fn is_accepted_dialect(hash: u64) -> bool {
    hash == dialect_hash() || hash == DIALECT_HASH_GOLDEN_1_1 || hash == DIALECT_HASH_GOLDEN_1_0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips() {
        let mut header = Header {
            major: FORMAT_MAJOR,
            minor: FORMAT_MINOR,
            flags: FLAG_CANONICAL,
            header_size: HEADER_SIZE as u16,
            content_hash: [7u8; 32],
            dialect_hash: dialect_hash(),
            total_size: 512,
            sections: [SectionSpan::default(); SECTION_COUNT],
        };
        header.span_mut(Section::Nodes).offset = 192;
        header.span_mut(Section::Nodes).count = 3;
        let mut bytes = vec![0u8; HEADER_SIZE];
        header.write(&mut bytes);
        let parsed = Header::parse(&bytes).expect("parse");
        assert_eq!(parsed, header);
    }

    #[test]
    fn rejects_short_and_misversioned_input() {
        assert_eq!(Header::parse(b"AI"), Err(Error::Magic));
        assert_eq!(Header::parse(b"XXXX").unwrap_err(), Error::Magic);
        let mut bytes = vec![0u8; HEADER_SIZE];
        bytes[0..4].copy_from_slice(&MAGIC);
        // major defaults to 0 in the zeroed buffer
        assert!(matches!(Header::parse(&bytes), Err(Error::VersionMajor(0))));
        bytes[4..6].copy_from_slice(&FORMAT_MAJOR.to_le_bytes());
        // A zeroed header-size field is refused before any section is read.
        assert_eq!(Header::parse(&bytes).unwrap_err(), Error::HeaderSize(0));
        bytes[10..12].copy_from_slice(&(HEADER_SIZE as u16).to_le_bytes());
        // A zero total size cannot contain even the header.
        assert_eq!(
            Header::parse(&bytes).unwrap_err(),
            Error::Offset {
                section: "total-size",
                offset: 0,
            }
        );
        bytes[56..64].copy_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
        assert!(Header::parse(&bytes).is_ok());
    }

    #[test]
    fn alignment_and_rounding() {
        assert_eq!(align8(0), 0);
        assert_eq!(align8(1), 8);
        assert_eq!(align8(8), 8);
        assert_eq!(align8(9), 16);
    }

    #[test]
    fn floats_canonicalize() {
        assert_eq!(canonical_f64(-0.0).to_bits(), 0.0f64.to_bits());
        assert_eq!(canonical_f64(f64::NAN).to_bits(), CANONICAL_NAN_BITS);
        assert_eq!(canonical_f64(1.5), 1.5);
    }

    #[test]
    fn dialect_hash_is_stable() {
        assert_eq!(dialect_hash(), dialect_hash());
        assert_ne!(dialect_hash(), 0);
    }
}
