//! Structural validation of untrusted images.
//!
//! Validation is total and fail-closed: every byte of the buffer is accounted
//! for before any caller receives a node, a string, a blob or a
//! [`crate::view::InfinityView`]. The checker enforces the canonical form as
//! well as safety — sorted symbol tables, zeroed padding, zeroed unused record
//! fields — so a validated image cannot carry covert payload in slack space,
//! and a validated image re-encodes to itself.
//!
//! Work is bounded by [`Limits`]: counts are checked against the remaining
//! bytes before allocation, traversals are iterative (no recursion), and every
//! reference is bounds-checked.

// Module-level: item docs for this layer live in docs/spec/layout.md and
// docs/spec/streaming.md; the crate root keeps deny(missing_docs) for the
// hand-written public surface.
#![allow(missing_docs)]

use crate::encode::{hash_image, NodeRec};
use crate::error::{Error, Result};
use crate::ir::{NodeId, ProvEntry, ProvValue, Provenance};
use crate::layout::{
    align8, is_accepted_dialect, read_u32, read_u64, Header, Limits, Meta, Section,
    BLOB_ENTRY_SIZE, EXT_DIR_SIZE, FIELD_SIZE, FLAG_ANNOTATIONS, FLAG_EXTENSIONS, FLAG_PROVENANCE,
    FLAG_SECRETS, HEADER_SIZE, NODE_FLAG_0, NODE_FLAG_1, NODE_FLAG_KNOWN, NODE_RECORD_SIZE,
    PROV_ENTRY_SIZE, PROV_HEADER_SIZE, SECTION_COUNT,
};
use crate::unit::{UnitTag, UNIT_NAMED};

use std::mem::size_of;

/// A validated image plus zero-copy accessors.
#[derive(Clone, Copy)]
pub struct Validated<'a> {
    buf: &'a [u8],
    header: Header,
    ends: [u64; SECTION_COUNT],
    limits: Limits,
    /// Whether the stored content hash was recomputed and checked.
    hash_verified: bool,
}

/// Printing a validated image never prints its bytes: the buffer carries the
/// secret heap, and a `{:?}` in a log or a crash report must not become a leak
/// channel.
impl std::fmt::Debug for Validated<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validated")
            .field("bytes", &self.buf.len())
            .field(
                "content_hash",
                &crate::ir::hash_hex(&self.header.content_hash),
            )
            .field("nodes", &self.header.span(Section::Nodes).count)
            .finish()
    }
}

impl<'a> Validated<'a> {
    /// Parse and validate `buf`.
    pub fn new(buf: &'a [u8], opts: crate::layout::DecodeOpts) -> Result<Self> {
        opts.limits.check()?;
        let header = Header::parse(buf)?;
        // The accepted set is the current dialect plus the legacy 1.0 dialect
        // (INF-03 / BND-F1 / R2-VER-03): a stored 1.0 image passes the dialect
        // gate under a 1.1 decoder instead of dying here with no recovery path.
        // It is structurally valid (lenient options accept it) but not canonical
        // under 1.1, so the default canonical proof still reports it and the
        // migration is re-encode; see `validate_canonical`.
        if !is_accepted_dialect(header.dialect_hash) {
            return Err(Error::DialectMismatch(header.dialect_hash));
        }
        let limits = opts.limits;
        if buf.len() as u64 > limits.max_total_bytes {
            return Err(Error::Limit {
                kind: "total bytes",
                limit: limits.max_total_bytes,
            });
        }
        validate_counts(&header, limits)?;
        validate_working_bytes(&header, limits)?;
        let ends = validate_layout(buf, &header)?;
        let validated = Validated {
            buf,
            header,
            ends,
            limits,
            hash_verified: opts.verify_hash,
        };

        if header.flags & FLAG_ANNOTATIONS != 0 && validated.span(Section::Annotations).count == 0 {
            return Err(Error::Annotation {
                id: 0,
                reason: "annotations flag set with an empty table",
            });
        }
        if header.flags & FLAG_ANNOTATIONS == 0 && validated.span(Section::Annotations).count != 0 {
            return Err(Error::Annotation {
                id: 0,
                reason: "annotations present without the flag",
            });
        }
        if header.flags & FLAG_PROVENANCE != 0 && validated.span(Section::Provenance).count == 0 {
            return Err(Error::Provenance("provenance flag with an empty block"));
        }
        if header.flags & FLAG_PROVENANCE == 0 && validated.span(Section::Provenance).count != 0 {
            return Err(Error::Provenance("provenance block without the flag"));
        }
        if header.flags & FLAG_EXTENSIONS != 0 && validated.span(Section::Extensions).count == 0 {
            return Err(Error::Extension {
                tag: 0,
                reason: "extensions flag with an empty directory",
            });
        }
        if header.flags & FLAG_EXTENSIONS == 0 && validated.span(Section::Extensions).count != 0 {
            return Err(Error::Extension {
                tag: 0,
                reason: "extension blocks without the flag",
            });
        }
        if header.flags & FLAG_SECRETS != 0 && validated.span(Section::Secrets).count == 0 {
            return Err(Error::SecretEntry(0));
        }
        if header.flags & FLAG_SECRETS == 0 && validated.span(Section::Secrets).count != 0 {
            return Err(Error::SecretEntry(0));
        }

        // Every aux entry must be referenced exactly once, by a type or a node.
        // The range checks below bound each reference; this bitmap closes the
        // holes and overlaps that a canonical image never has (the encoder appends
        // every entry from one of the two places).
        let aux_count = validated.span(Section::Aux).count as usize;
        let mut aux_used = vec![false; aux_count];
        validated.check_strings()?;
        validated.check_units(limits)?;
        validated.check_types(limits, &mut aux_used)?;
        validated.check_numbers()?;
        validated.check_hashes()?;
        validated.check_secrets(limits)?;
        validated.check_blobs(limits)?;
        validated.check_nodes(limits, &mut aux_used)?;
        if let Some(index) = aux_used.iter().position(|used| !used) {
            return Err(Error::AuxUnreferenced {
                index: index as u32,
            });
        }
        validated.check_fields()?;
        validated.check_parts()?;
        validated.check_edges()?;
        validated.check_annotations()?;
        validated.check_provenance(limits)?;
        validated.check_extensions(limits)?;
        validated.check_reachability()?;
        validated.check_acyclic()?;
        validated.check_annotation_depth()?;
        validated.check_depth(limits)?;

        if opts.verify_hash {
            let computed = hash_image(buf)?;
            if computed != header.content_hash {
                return Err(Error::HashMismatch);
            }
        }
        if opts.verify_canonical {
            // Any failure to reproduce the image is a canonical-form fault, not an
            // encoder fault: the caller asked "is this the canonical encoding of
            // its own content", and the answer is no.
            // A decode fault here means the bytes are corrupt, not merely
            // non-canonical, so its precise code is kept. Only a re-encode that
            // differs from the input is the canonical-form answer.
            let module = crate::decode::decode_validated(&validated)?;
            // R2-INF-ENC-02 review round 1, F1 (HIGH): the proof used to
            // re-encode with `Limits::default()`, so an image admitted
            // under the caller's raised ceilings was refused by its own
            // proof with the default ceiling (`"provenance"` 65,536 /
            // `"string bytes"` 67,108,864). The proof runs under the
            // caller's `DecodeOpts` (docs/spec/layout.md:808-810), so it
            // re-encodes with the same limits the decode just passed.
            let mut image = Vec::new();
            crate::encode::encode_into_with_opts_limits(
                &module,
                &mut image,
                crate::layout::EncodeOpts {
                    mark_canonical: true,
                    // The module comes from decode_validated, so it has no
                    // unreachable nodes (the wire validator refuses them);
                    // the default fail-closed rule applies (INF-04).
                    drop_unreachable: false,
                },
                validated.limits,
            )
            .map_err(|error| match error {
                // A ceiling is not a canonicality answer.
                Error::Limit { .. } => error,
                // R2-INF-CANON-01 dialect-bump follow-up 4 F2 (MEDIUM):
                // the re-encode can hit the depth ceiling when promotion
                // grows a child past 4096 (Shape B) -- that is a depth
                // refusal, not a canonicality verdict.
                Error::Depth { .. } => error,
                _ => Error::NotCanonical,
            })?;
            if image != buf {
                return Err(Error::NotCanonical);
            }
        }
        Ok(validated)
    }

    /// Whether the stored content hash was recomputed and checked.
    ///
    /// With `DecodeOpts { verify_hash: false }` the header's hash is a claim
    /// the reader never checked; a consumer that uses the hash as identity must
    /// require this to be `true`.
    pub fn hash_verified(&self) -> bool {
        self.hash_verified
    }

    /// The validated image, byte for byte.
    ///
    /// This is the caller's own buffer, so it exposes nothing the caller did
    /// not already hold. It is not a redacted view: `section(Section::Secrets)`
    /// returns the secret heap verbatim. ADR-0010's rule is about a library
    /// type that hands out secret text (no `SecretBytes` accessor does); a
    /// wrapper over a caller-supplied buffer is outside it. Keep the distinction
    /// when adding a convenience accessor.
    pub fn buf(&self) -> &'a [u8] {
        self.buf
    }

    /// The limits this image was validated against.
    pub fn limits_snapshot(&self) -> Limits {
        self.limits
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn limits_span(&self, section: Section) -> (u32, u32) {
        let span = self.header.span(section);
        (span.offset, span.count)
    }

    pub fn span(&self, section: Section) -> crate::layout::SectionSpan {
        self.header.span(section)
    }

    /// Byte length of a section body (from its offset to its computed end).
    pub fn section_len(&self, section: Section) -> u64 {
        self.ends[section as usize] - self.header.span(section).offset as u64
    }

    /// One section body, verbatim.
    ///
    /// `Section::Secrets` is the secret heap: the bytes the caller supplied,
    /// with no redaction (see [`Validated::buf`]). Every other section is
    /// structural.
    pub fn section(&self, section: Section) -> &'a [u8] {
        let (offset, _) = self.limits_span(section);
        let end = self.ends[section as usize];
        &self.buf[offset as usize..end as usize]
    }

    /// `Meta` describing this image.
    pub fn meta(&self) -> Meta {
        let header = &self.header;
        Meta {
            flags: header.flags,
            major: header.major,
            minor: header.minor,
            dialect_hash: header.dialect_hash,
            content_hash: header.content_hash,
            total_size: header.total_size,
            nodes: header.span(Section::Nodes).count,
            edges: header.span(Section::Edges).count,
            strings: header.span(Section::Strings).count,
            string_bytes: self.string_heap_len(),
            blobs: header.span(Section::Blobs).count,
            blob_bytes: self.blob_heap_len(),
            annotations: header.span(Section::Annotations).count,
            units: header.span(Section::Units).count,
            types: header.span(Section::Types).count,
            secrets: header.span(Section::Secrets).count,
            extensions: header.span(Section::Extensions).count,
        }
    }

    pub fn node_count(&self) -> u32 {
        self.header.span(Section::Nodes).count
    }

    /// Read a node record.
    pub(crate) fn node(&self, id: NodeId) -> Result<NodeRec> {
        let count = self.node_count();
        if id.0 >= count {
            return Err(Error::NodeRef(id.0));
        }
        let start = self.header.span(Section::Nodes).offset as usize;
        let offset = start
            .checked_add(id.index() * NODE_RECORD_SIZE)
            .ok_or(Error::Offset {
                section: "nodes",
                offset: start as u64,
            })?;
        let end = offset.checked_add(NODE_RECORD_SIZE).ok_or(Error::Offset {
            section: "nodes",
            offset: offset as u64,
        })?;
        // `validate_layout` proved the span is inside the buffer; a checked
        // slice keeps a future gap from turning into a panic in a public API.
        let rec = self.buf.get(offset..end).ok_or(Error::Offset {
            section: "nodes",
            offset: offset as u64,
        })?;
        // Bytes 2..4 of a node record are reserved and must be zero. They are
        // covered by the content hash, so flipping one also breaks the hash --
        // and even with a recomputed hash the image is refused below: a
        // non-zero reserved byte fails validation outright, so no hidden data
        // can ride inside the module's identity.
        if rec[2] != 0 || rec[3] != 0 {
            return Err(Error::Node {
                id: id.0,
                reason: "non-zero node reserved bytes",
            });
        }
        Ok(NodeRec {
            kind: rec[0],
            flags: rec[1],
            aux: u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]),
            a: u64::from_le_bytes(rec[8..16].try_into().expect("8 bytes")),
            b: u64::from_le_bytes(rec[16..24].try_into().expect("8 bytes")),
            c: u64::from_le_bytes(rec[24..32].try_into().expect("8 bytes")),
        })
    }

    /// Read a child index entry.
    pub fn child(&self, index: u32) -> Result<u32> {
        let count = self.header.span(Section::Children).count;
        if index >= count {
            return Err(Error::Node {
                id: index,
                reason: "child index out of range",
            });
        }
        let offset = self.header.span(Section::Children).offset as usize + index as usize * 4;
        read_u32(self.buf, offset)
    }

    /// Read a field entry (string id, node id).
    pub fn field(&self, index: u32) -> Result<(u32, NodeId)> {
        let count = self.header.span(Section::Fields).count;
        if index >= count {
            return Err(Error::Node {
                id: index,
                reason: "field index out of range",
            });
        }
        let offset =
            self.header.span(Section::Fields).offset as usize + index as usize * FIELD_SIZE;
        let name = read_u32(self.buf, offset)?;
        let node = read_u32(self.buf, offset + 8)?;
        Ok((name, NodeId(node)))
    }

    /// Read an interpolation part (tag, value).
    pub fn part(&self, index: u32) -> Result<(u32, u32)> {
        let count = self.header.span(Section::Parts).count;
        if index >= count {
            return Err(Error::Node {
                id: index,
                reason: "part index out of range",
            });
        }
        let offset = self.header.span(Section::Parts).offset as usize + index as usize * 8;
        Ok((read_u32(self.buf, offset)?, read_u32(self.buf, offset + 4)?))
    }

    /// Read an edge (from, to).
    pub fn edge(&self, index: u32) -> Result<(u32, u32)> {
        let count = self.header.span(Section::Edges).count;
        if index >= count {
            return Err(Error::Edge {
                from: index,
                to: index,
            });
        }
        let offset = self.header.span(Section::Edges).offset as usize + index as usize * 8;
        Ok((read_u32(self.buf, offset)?, read_u32(self.buf, offset + 4)?))
    }

    /// Byte length of the string heap (excluding the offset table).
    pub fn string_heap_len(&self) -> u32 {
        let count = self.header.span(Section::Strings).count;
        if count == 0 {
            return 0;
        }
        // `validate_layout` proved the section end is exactly the heap end
        // (`section_end` reads this same word), so the length is the validated
        // end minus the heap start -- no buffer read, and no `unwrap_or(0)`
        // silently masking a truncated table (INF-L03).
        let heap = self.header.span(Section::Strings).offset as u64 + (count as u64 + 1) * 4;
        let len = self.ends[Section::Strings as usize].saturating_sub(heap);
        len.min(u32::MAX as u64) as u32
    }

    /// Borrow string `id` directly from the buffer (zero copy).
    pub fn string(&self, id: u32) -> Result<&'a str> {
        let count = self.header.span(Section::Strings).count;
        if id >= count {
            return Err(Error::StringRef(id));
        }
        let table = self.header.span(Section::Strings).offset as usize;
        let start = read_u32(self.buf, table + id as usize * 4)?;
        let end = read_u32(self.buf, table + id as usize * 4 + 4)?;
        let heap = table + (count as usize + 1) * 4;
        // The range is data-dependent (both ends come from the table), so a
        // per-call check is what keeps a validator gap -- or a buffer mutated
        // after validation -- from turning into a panic here (INF-L03).
        // `buf.get` alone is not enough: an end past the section end but
        // inside the buffer would silently read the next section's bytes.
        // `blob()`/`secret()` already check the range against `ends` this way.
        let start = heap
            .checked_add(start as usize)
            .ok_or(Error::StringRef(id))?;
        let end = heap.checked_add(end as usize).ok_or(Error::StringRef(id))?;
        if end > self.ends[Section::Strings as usize] as usize {
            return Err(Error::StringRef(id));
        }
        let bytes = self.buf.get(start..end).ok_or(Error::StringRef(id))?;
        std::str::from_utf8(bytes).map_err(|_| Error::Utf8 {
            offset: start as u64,
        })
    }

    /// Total blob payload heap length.
    pub fn blob_heap_len(&self) -> u32 {
        let count = self.header.span(Section::Blobs).count;
        if count == 0 {
            return 0;
        }
        // `validate_layout` proved the section end is exactly the heap end
        // (`section_end` sums the entry lengths), and `check_blobs` proved
        // the payloads contiguous from the heap start, so the length is the
        // validated end minus the heap start -- no buffer read, and no
        // `unwrap_or(0)` silently masking a truncated table (INF-L03).
        let heap =
            self.header.span(Section::Blobs).offset as u64 + count as u64 * BLOB_ENTRY_SIZE as u64;
        let len = self.ends[Section::Blobs as usize].saturating_sub(heap);
        len.min(u32::MAX as u64) as u32
    }

    /// Read a blob index entry: (hash, offset-in-heap, length).
    pub fn blob_entry(&self, id: u32) -> Result<([u8; 32], u32, u32)> {
        let count = self.header.span(Section::Blobs).count;
        if id >= count {
            return Err(Error::Blob {
                id,
                reason: "index out of range",
            });
        }
        let offset =
            self.header.span(Section::Blobs).offset as usize + id as usize * BLOB_ENTRY_SIZE;
        let end = offset.checked_add(32).ok_or(Error::Blob {
            id,
            reason: "entry out of range",
        })?;
        // Same unchecked-slice class as `hash_entry` (INF-L03): the range is
        // index-derived and layout-validated, so this is defence in depth --
        // a validator gap must report `Error::Blob`, never panic.
        let mut hash = [0u8; 32];
        hash.copy_from_slice(self.buf.get(offset..end).ok_or(Error::Blob {
            id,
            reason: "entry out of range",
        })?);
        Ok((
            hash,
            read_u32(self.buf, offset + 32)?,
            read_u32(self.buf, offset + 36)?,
        ))
    }

    /// Borrow a blob payload directly from the buffer (zero copy).
    pub fn blob(&self, id: u32) -> Result<&'a [u8]> {
        let count = self.header.span(Section::Blobs).count;
        let (_, off, len) = self.blob_entry(id)?;
        let heap =
            self.header.span(Section::Blobs).offset as usize + count as usize * BLOB_ENTRY_SIZE;
        let start = heap + off as usize;
        let end = start + len as usize;
        if end > self.ends[Section::Blobs as usize] as usize {
            return Err(Error::Blob {
                id,
                reason: "payload out of range",
            });
        }
        Ok(&self.buf[start..end])
    }

    /// Read an annotation record: (node, kind, a, b).
    pub fn annotation(&self, index: u32) -> Result<(u32, u32, u32, u32)> {
        let count = self.header.span(Section::Annotations).count;
        if index >= count {
            return Err(Error::Annotation {
                id: index,
                reason: "index out of range",
            });
        }
        let offset = self.header.span(Section::Annotations).offset as usize + index as usize * 16;
        Ok((
            read_u32(self.buf, offset)?,
            read_u32(self.buf, offset + 4)?,
            read_u32(self.buf, offset + 8)?,
            read_u32(self.buf, offset + 12)?,
        ))
    }

    /// Resolve a unit table entry.
    pub fn unit(&self, id: u32) -> Result<UnitTag> {
        let count = self.header.span(Section::Units).count;
        if id >= count {
            return Err(Error::UnitRef(id));
        }
        let offset = self.header.span(Section::Units).offset as usize + id as usize * 8;
        let disc = read_u32(self.buf, offset)?;
        let name = read_u32(self.buf, offset + 4)?;
        if disc == UNIT_NAMED {
            Ok(UnitTag::Named(self.string(name)?.to_string()))
        } else {
            UnitTag::from_discriminant(disc).ok_or(Error::UnknownUnit(disc))
        }
    }

    /// Bytes a `Named` unit entry would clone on decode, without cloning
    /// it: the length of the unit name for a named unit, 0 for a built-in
    /// discriminant. The decoded-bytes budget (INF-01) charges a named unit
    /// once per `Quantity` node that names it; measuring through `unit()`
    /// would allocate the name on every call, so the budget measures here.
    pub(crate) fn unit_name_len(&self, id: u32) -> Result<u64> {
        let count = self.header.span(Section::Units).count;
        if id >= count {
            return Err(Error::UnitRef(id));
        }
        let offset = self.header.span(Section::Units).offset as usize + id as usize * 8;
        let disc = read_u32(self.buf, offset)?;
        let name = read_u32(self.buf, offset + 4)?;
        if disc == UNIT_NAMED {
            Ok(self.string(name)?.len() as u64)
        } else {
            Ok(0)
        }
    }

    /// Read a type table entry: (code, flags, aux start, aux count).
    pub fn type_entry(&self, id: u32) -> Result<(u32, u32, u32, u32)> {
        let count = self.header.span(Section::Types).count;
        if id >= count {
            return Err(Error::Type {
                id,
                reason: "index out of range",
            });
        }
        let offset = self.header.span(Section::Types).offset as usize + id as usize * 16;
        Ok((
            read_u32(self.buf, offset)?,
            read_u32(self.buf, offset + 4)?,
            read_u32(self.buf, offset + 8)?,
            read_u32(self.buf, offset + 12)?,
        ))
    }

    /// Read an aux record.
    pub fn aux(&self, index: u32) -> Result<(u32, u32)> {
        let count = self.header.span(Section::Aux).count;
        if index >= count {
            return Err(Error::Node {
                id: index,
                reason: "aux index out of range",
            });
        }
        let offset = self.header.span(Section::Aux).offset as usize + index as usize * 8;
        Ok((read_u32(self.buf, offset)?, read_u32(self.buf, offset + 4)?))
    }

    /// Read a number table entry.
    pub fn number(&self, index: u32) -> Result<i64> {
        let count = self.header.span(Section::Numbers).count;
        if index >= count {
            return Err(Error::Node {
                id: index,
                reason: "number index out of range",
            });
        }
        let offset = self.header.span(Section::Numbers).offset as usize + index as usize * 8;
        Ok(read_u64(self.buf, offset)? as i64)
    }

    /// Borrow a secret's raw bytes.
    ///
    /// Crate-internal on purpose: a public accessor would be an unlock API, and
    /// the whole point of structural secrets is that they cannot be read out.
    /// The decoder and the redaction paths are the only callers.
    pub(crate) fn secret(&self, id: u32) -> Result<&'a [u8]> {
        let count = self.header.span(Section::Secrets).count;
        if id >= count {
            return Err(Error::SecretEntry(id));
        }
        let table = self.header.span(Section::Secrets).offset as usize;
        let off = read_u32(self.buf, table + id as usize * 8)?;
        let len = read_u32(self.buf, table + id as usize * 8 + 4)?;
        let heap = table + count as usize * 8;
        let start = heap + off as usize;
        let end = start + len as usize;
        if end > self.ends[Section::Secrets as usize] as usize {
            return Err(Error::SecretEntry(id));
        }
        Ok(&self.buf[start..end])
    }

    /// Read a hash table entry. The entry offset is computed with
    /// checked arithmetic and the whole 32-byte read is bounds-checked
    /// against the hashes section end: a table range fault is an offset
    /// fault (`Error::Offset`, section `hashes`), never a panic or a
    /// wrap -- the same shape `extension_entry` and `binding_entry`
    /// already use (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F3).
    pub fn hash_entry(&self, index: u32) -> Result<[u8; 32]> {
        let count = self.header.span(Section::Hashes).count;
        if index >= count {
            // A hash-table range fault is an offset fault, not a provenance
            // parse fault: a caller routing on the code must not hand it to the
            // provenance reader.
            return Err(Error::Offset {
                section: "hashes",
                offset: u64::from(index),
            });
        }
        let base = self.header.span(Section::Hashes).offset as usize;
        // Checked arithmetic throughout: `index * 32` in `usize`
        // wraps on a 32-bit target for a near-`u32::MAX` count and would
        // panic in a debug build, so a broken `Validated` invariant must
        // report, never wrap or panic.
        let offset = base
            .checked_add((index as usize).checked_mul(32).ok_or(Error::Offset {
                section: "hashes",
                offset: u64::from(index),
            })?)
            .ok_or(Error::Offset {
                section: "hashes",
                offset: u64::from(index),
            })?;
        let end = offset.checked_add(32).ok_or(Error::Offset {
            section: "hashes",
            offset: offset as u64,
        })?;
        // `validate_layout` proved the table is inside the buffer, so this
        // is defence in depth: a validator gap must report `Error::Offset`,
        // never read past the section end.
        if end > self.ends[Section::Hashes as usize] as usize {
            return Err(Error::Offset {
                section: "hashes",
                offset: offset as u64,
            });
        }
        // `validate_layout` proved the table is inside the buffer, so this
        // `get` is defence in depth (INF-L03): a validator gap must report
        // `Error::Offset`, never panic -- the same shape `node()` already uses.
        let mut hash = [0u8; 32];
        hash.copy_from_slice(self.buf.get(offset..end).ok_or(Error::Offset {
            section: "hashes",
            offset: offset as u64,
        })?);
        Ok(hash)
    }

    /// Read one extension directory entry: (tag, payload offset, payload len).
    /// The entry offset is computed with checked arithmetic and the whole
    /// 16-byte read is bounds-checked against the extensions section end:
    /// a table range fault is an offset fault (`Error::Offset`, section
    /// `extensions`), never a panic or a wrap -- the same shape `hash_entry`
    /// and `binding_entry` already use
    /// (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F4).
    pub fn extension_entry(&self, index: u32) -> Result<(u64, u32, u32)> {
        let count = self.header.span(Section::Extensions).count;
        if index >= count {
            // An extension-directory range fault is an offset fault, not an
            // extension fault: the index is not a tag, and a caller routing
            // on the tag must not be handed a directory index disguised as
            // one -- the same shape `hash_entry` already uses.
            return Err(Error::Offset {
                section: "extensions",
                offset: u64::from(index),
            });
        }
        let base = self.header.span(Section::Extensions).offset as usize;
        // Checked arithmetic throughout: `index * 16` in `usize`
        // wraps on a 32-bit target for a near-`u32::MAX` count and would
        // panic in a debug build, so a broken `Validated` invariant must
        // report, never wrap or panic.
        let offset = base
            .checked_add((index as usize).checked_mul(16).ok_or(Error::Offset {
                section: "extensions",
                offset: u64::from(index),
            })?)
            .ok_or(Error::Offset {
                section: "extensions",
                offset: u64::from(index),
            })?;
        let end = offset.checked_add(16).ok_or(Error::Offset {
            section: "extensions",
            offset: offset as u64,
        })?;
        // `validate_layout` proved the table is inside the buffer, so this
        // is defence in depth: a validator gap must report `Error::Offset`,
        // never read past the section end.
        if end > self.ends[Section::Extensions as usize] as usize {
            return Err(Error::Offset {
                section: "extensions",
                offset: offset as u64,
            });
        }
        Ok((
            read_u64(self.buf, offset)?,
            read_u32(self.buf, offset + 8)?,
            read_u32(self.buf, offset + 12)?,
        ))
    }

    /// Borrow an extension payload (zero copy).
    pub fn extension_payload(&self, offset: u32, len: u32) -> Result<&'a [u8]> {
        let start = offset as usize;
        let end = start.checked_add(len as usize).ok_or(Error::Extension {
            tag: 0,
            reason: "payload length overflows",
        })?;
        let section = self.header.span(Section::Extensions);
        if start < section.offset as usize || end > self.ends[Section::Extensions as usize] as usize
        {
            return Err(Error::Extension {
                tag: 0,
                reason: "payload out of range",
            });
        }
        Ok(&self.buf[start..end])
    }

    /// Parse the provenance block.
    ///
    /// The returned text is redacted against the module's secrets
    /// (R2-INF-VAL-03): a provenance entry's value is a string id, so on a
    /// merely-validated (non-canonical) image it can point at any string in
    /// the public heap -- including a string that contains a secret
    /// literal. The default path already refuses such an image (INF-02),
    /// but a leniently validated image reaches this accessor, so the
    /// redaction happens here, for every caller, using the same
    /// `***SECRET***` marker `prepare` substitutes at encode time. A
    /// canonical image is unaffected: its provenance was already redacted
    /// at encode time, so the redaction is a no-op there.
    pub fn provenance(&self) -> Result<Option<Provenance>> {
        let len = self.header.span(Section::Provenance).count as usize;
        if len == 0 {
            return Ok(None);
        }
        let start = self.header.span(Section::Provenance).offset as usize;
        if len < PROV_HEADER_SIZE {
            return Err(Error::Provenance("block shorter than its header"));
        }
        let block = &self.buf[start..start + len];
        let version = read_u32(block, 0)?;
        if version != 1 {
            return Err(Error::Provenance("unsupported provenance version"));
        }
        let count = read_u32(block, 4)?;
        let timestamp_ms = read_u64(block, 8)?;
        let read_sid = |offset: usize| -> Result<Option<String>> {
            let id = read_u32(block, offset)?;
            if id == u32::MAX {
                Ok(None)
            } else {
                // A provenance reference that dangles is a provenance fault; the
                // string/number accessors would otherwise leak their own codes and
                // send a caller branching on codes down the wrong path.
                self.string(id)
                    .map(|text| Some(text.to_string()))
                    .map_err(|_| Error::Provenance("dangling provenance string"))
            }
        };
        let producer = read_sid(16)?;
        let model = read_sid(20)?;
        let tool = read_sid(24)?;
        let flags = read_u32(block, 28)?;
        if flags & !1 != 0 {
            return Err(Error::Provenance("unknown provenance flags"));
        }
        let parent = if flags & 1 != 0 {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&block[32..64]);
            Some(hash)
        } else {
            if block[32..64].iter().any(|byte| *byte != 0) {
                return Err(Error::Provenance("parent hash without the flag"));
            }
            None
        };
        if block[64..PROV_HEADER_SIZE].iter().any(|byte| *byte != 0) {
            return Err(Error::Provenance("non-zero provenance reserved bytes"));
        }
        // Row 1402 (HIGH): reserve the exact feasible count. The old
        // `count.min(1024)` grew by doubling, so the retained capacity
        // could reach ~2x the decoded-bytes charge, which bills exactly
        // `count * size_of::<ProvEntry>()` (1,025 entries: 2,048 slots =
        // 131,072 B against a 71,750 B charge). The cap is exact for
        // validated images (`check_provenance` already proves
        // `96 + count*16 <= len`) and still bounded on a broken invariant.
        let cap =
            (count as usize).min(block.len().saturating_sub(PROV_HEADER_SIZE) / PROV_ENTRY_SIZE);
        let mut entries = Vec::with_capacity(cap);
        for index in 0..count as usize {
            let offset = PROV_HEADER_SIZE
                .checked_add(
                    index
                        .checked_mul(PROV_ENTRY_SIZE)
                        .ok_or(Error::Provenance("provenance entry offset overflows"))?,
                )
                .ok_or(Error::Provenance("provenance entry offset overflows"))?;
            if offset + PROV_ENTRY_SIZE > block.len() {
                return Err(Error::Provenance("entry exceeds block"));
            }
            let kind = read_u32(block, offset)?;
            let key = self.string(read_u32(block, offset + 4)?)?.to_string();
            let a = read_u32(block, offset + 8)?;
            let b = read_u32(block, offset + 12)?;
            if kind > 3 {
                // Kinds 4+ are reserved. Accepting them would decode to a
                // value that re-encodes as kind 3, i.e. a non-canonical image.
                return Err(Error::Provenance("reserved provenance entry kind"));
            }
            if b != 0 {
                return Err(Error::Provenance("non-zero entry reserved word"));
            }
            let value = match kind {
                0 => ProvValue::Text(
                    self.string(a)
                        .map_err(|_| Error::Provenance("dangling provenance string"))?
                        .to_string(),
                ),
                1 => ProvValue::Int(
                    self.number(a)
                        .map_err(|_| Error::Provenance("dangling provenance number"))?,
                ),
                2 => {
                    if a > 1 {
                        return Err(Error::Provenance("flag entry is not 0/1"));
                    }
                    ProvValue::Flag(a == 1)
                }
                3 => ProvValue::Hash(
                    self.hash_entry(a)
                        .map_err(|_| Error::Provenance("dangling provenance hash"))?,
                ),
                _ => unreachable!("kind checked above"),
            };
            entries.push(crate::ir::ProvEntry { key, value });
        }
        if PROV_HEADER_SIZE + count as usize * PROV_ENTRY_SIZE != block.len() {
            return Err(Error::Provenance("trailing bytes in provenance block"));
        }
        let provenance = Provenance {
            producer,
            timestamp_ms,
            model,
            tool,
            parent,
            entries,
        };
        Ok(Some(self.redact_provenance(provenance)?))
    }

    /// Redact provenance text against the module's secrets (R2-INF-VAL-03).
    ///
    /// Mirrors the encode-time `redact_provenance` in `canonical.rs`:
    /// producer, model, tool, entry keys and `Text` values are passed
    /// through `crate::canonical::redact_text`, so a secret literal -- or a
    /// string that contains one -- is replaced by the `***SECRET***`
    /// marker. Hash, `Int` and `Flag` values carry no text and are left
    /// alone, as is the parent hash.
    ///
    /// Secrets are raw bytes: one that is not valid UTF-8 is skipped, which
    /// is sound because a byte sequence that is not valid UTF-8 cannot
    /// occur inside valid UTF-8 provenance text. A secret that cannot be
    /// read is a broken `Validated` invariant, so it fails closed instead
    /// of being silently skipped.
    fn redact_provenance(&self, mut provenance: Provenance) -> Result<Provenance> {
        let count = self.header.span(Section::Secrets).count;
        if count == 0 {
            return Ok(provenance);
        }
        let mut secrets = Vec::new();
        for id in 0..count {
            let bytes = self.secret(id)?;
            if let Ok(text) = std::str::from_utf8(bytes) {
                if !text.is_empty() {
                    secrets.push(text.to_string());
                }
            }
        }
        if secrets.is_empty() {
            return Ok(provenance);
        }
        let redact = |text: &str| crate::canonical::redact_text(text, &secrets);
        provenance.producer = provenance.producer.map(|text| redact(&text));
        provenance.model = provenance.model.map(|text| redact(&text));
        provenance.tool = provenance.tool.map(|text| redact(&text));
        for entry in &mut provenance.entries {
            entry.key = redact(&entry.key);
            if let ProvValue::Text(text) = &entry.value {
                entry.value = ProvValue::Text(redact(text));
            }
        }
        Ok(provenance)
    }

    /// Bytes `provenance()` would clone as owned strings, without cloning
    /// them: producer/model/tool names plus, per entry, the key and the
    /// `Text` value. The decoded-bytes budget (INF-01) charges provenance
    /// strings because many entries may reference one shared string. The
    /// walk mirrors `provenance()` exactly (same offsets, same bounds
    /// checks) so the charge and the clone can never disagree about which
    /// strings exist; any inconsistency surfaces as the same
    /// `Error::Provenance` the clone path would return.
    pub(crate) fn provenance_string_bytes(&self) -> Result<u64> {
        let len = self.header.span(Section::Provenance).count as usize;
        if len == 0 {
            return Ok(0);
        }
        let start = self.header.span(Section::Provenance).offset as usize;
        if len < PROV_HEADER_SIZE {
            return Err(Error::Provenance("block shorter than its header"));
        }
        let block = &self.buf[start..start + len];
        let version = read_u32(block, 0)?;
        if version != 1 {
            return Err(Error::Provenance("unsupported provenance version"));
        }
        let count = read_u32(block, 4)?;
        let mut total: u64 = 0;
        let sid_len = |offset: usize| -> Result<u64> {
            let id = read_u32(block, offset)?;
            if id == u32::MAX {
                Ok(0)
            } else {
                self.string(id)
                    .map(|text| text.len() as u64)
                    .map_err(|_| Error::Provenance("dangling provenance string"))
            }
        };
        for offset in [16, 20, 24] {
            total = total
                .checked_add(sid_len(offset)?)
                .ok_or(Error::Provenance("provenance string bytes overflow"))?;
        }
        for index in 0..count as usize {
            let offset = PROV_HEADER_SIZE
                .checked_add(
                    index
                        .checked_mul(PROV_ENTRY_SIZE)
                        .ok_or(Error::Provenance("provenance entry offset overflows"))?,
                )
                .ok_or(Error::Provenance("provenance entry offset overflows"))?;
            if offset + PROV_ENTRY_SIZE > block.len() {
                return Err(Error::Provenance("entry exceeds block"));
            }
            let kind = read_u32(block, offset)?;
            if kind > 3 {
                return Err(Error::Provenance("reserved provenance entry kind"));
            }
            let key = read_u32(block, offset + 4)?;
            total = total
                .checked_add(
                    self.string(key)
                        .map(|text| text.len() as u64)
                        .map_err(|_| Error::Provenance("dangling provenance string"))?,
                )
                .ok_or(Error::Provenance("provenance string bytes overflow"))?;
            if kind == 0 {
                let a = read_u32(block, offset + 8)?;
                total = total
                    .checked_add(
                        self.string(a)
                            .map(|text| text.len() as u64)
                            .map_err(|_| Error::Provenance("dangling provenance string"))?,
                    )
                    .ok_or(Error::Provenance("provenance string bytes overflow"))?;
            }
        }
        Ok(total)
    }

    /// Entry count of the provenance block, without materialising it: the
    /// decoded-bytes budget (INF-01) charges one `ProvEntry` struct per
    /// entry (R2-INF-DEC-03 rework 2, F1), so `check_decoded_budget` needs
    /// the count from the header alone. The walk mirrors the header checks
    /// of `provenance_string_bytes` (same offsets, same error mapping) so
    /// the count and the string charge can never disagree about which
    /// block exists.
    pub(crate) fn provenance_entry_count(&self) -> Result<u64> {
        let len = self.header.span(Section::Provenance).count as usize;
        if len == 0 {
            return Ok(0);
        }
        let start = self.header.span(Section::Provenance).offset as usize;
        if len < PROV_HEADER_SIZE {
            return Err(Error::Provenance("block shorter than its header"));
        }
        let block = &self.buf[start..start + len];
        let version = read_u32(block, 0)?;
        if version != 1 {
            return Err(Error::Provenance("unsupported provenance version"));
        }
        Ok(read_u32(block, 4)? as u64)
    }

    /// Module root recorded in the bindings index (row 0), if any.
    pub fn root(&self) -> Result<Option<NodeId>> {
        let count = self.header.span(Section::Bindings).count;
        if count == 0 {
            return Err(Error::Offset {
                section: "bindings",
                offset: self.header.span(Section::Bindings).offset as u64,
            });
        }
        let offset = self.header.span(Section::Bindings).offset as usize;
        let root = read_u32(self.buf, offset)?;
        if root == u32::MAX {
            Ok(None)
        } else if root < self.node_count() {
            Ok(Some(NodeId(root)))
        } else {
            Err(Error::NodeRef(root))
        }
    }

    /// Name bindings in canonical order (sorted by name). The entry
    /// offset is computed with checked arithmetic and the whole 8-byte
    /// read is bounds-checked against the bindings section end: a table
    /// range fault is an offset fault (`Error::Offset`, section
    /// `bindings`), never a panic or a wrap -- the same shape
    /// `hash_entry`, `extension_entry` and `binding_entry` already use
    /// (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F1).
    pub fn bindings(&self) -> Result<Vec<(&'a str, NodeId)>> {
        let count = self.header.span(Section::Bindings).count;
        if count == 0 {
            return Err(Error::Offset {
                section: "bindings",
                offset: self.header.span(Section::Bindings).offset as u64,
            });
        }
        let base = self.header.span(Section::Bindings).offset as usize;
        let mut out = Vec::with_capacity(count.saturating_sub(1) as usize);
        for index in 1..count {
            // Checked arithmetic throughout: `index * 8` in `usize`
            // wraps on a 32-bit target for a near-`u32::MAX` count and would
            // panic in a debug build, so a broken `Validated` invariant must
            // report, never wrap or panic.
            let offset = base
                .checked_add((index as usize).checked_mul(8).ok_or(Error::Offset {
                    section: "bindings",
                    offset: u64::from(index),
                })?)
                .ok_or(Error::Offset {
                    section: "bindings",
                    offset: u64::from(index),
                })?;
            let end = offset.checked_add(8).ok_or(Error::Offset {
                section: "bindings",
                offset: offset as u64,
            })?;
            // `validate_layout` proved the table is inside the buffer, so this
            // is defence in depth: a validator gap must report `Error::Offset`,
            // never read past the section end.
            if end > self.ends[Section::Bindings as usize] as usize {
                return Err(Error::Offset {
                    section: "bindings",
                    offset: offset as u64,
                });
            }
            let name = read_u32(self.buf, offset)?;
            let node = read_u32(self.buf, offset + 4)?;
            if node >= self.node_count() {
                return Err(Error::NodeRef(node));
            }
            out.push((self.string(name)?, NodeId(node)));
        }
        Ok(out)
    }

    /// Number of name bindings, without materialising the table: the
    /// bindings section holds the root entry plus one entry per binding,
    /// so the count is the section count minus one. The decoded-bytes
    /// budget (`check_decoded_budget`, `src/decode.rs`) needs the count
    /// to walk the entries one at a time through `binding_entry`
    /// instead of allocating the whole table with `bindings`.
    /// Errors exactly like `bindings` when the section is absent.
    pub(crate) fn binding_count(&self) -> Result<u32> {
        let count = self.header.span(Section::Bindings).count;
        if count == 0 {
            return Err(Error::Offset {
                section: "bindings",
                offset: self.header.span(Section::Bindings).offset as u64,
            });
        }
        Ok(count - 1)
    }

    /// Read one binding record (name string id, node id) by binding
    /// index (0 is the first binding; the root entry is not a binding
    /// and has no index here), without materialising the table. This is
    /// the non-allocating accessor the decoded-bytes budget pre-pass
    /// uses (CAND-R2-INF-DEC-03-R3-F3): the old pre-pass loop called
    /// `bindings`, which allocates one `(&str, NodeId)` per binding
    /// before charging a byte, contradicting the pre-pass
    /// doc claim that it "allocates nothing but the per-type member
    /// table". The record layout mirrors `bindings` exactly (8 bytes
    /// per entry, name id then node id, row 0 is the root), including
    /// its node-range check, so the two can never disagree about which
    /// record an index names. An out-of-range index is an offset fault
    /// (`Error::Offset`, section `bindings`), never a node fault: the
    /// index is not a node id.
    pub(crate) fn binding_entry(&self, index: u32) -> Result<(u32, NodeId)> {
        let count = self.header.span(Section::Bindings).count;
        if count == 0 {
            return Err(Error::Offset {
                section: "bindings",
                offset: self.header.span(Section::Bindings).offset as u64,
            });
        }
        if index >= count - 1 {
            // A binding-table range fault is an offset fault, not a node
            // fault: the index is not a node id, and a caller routing on
            // the code must not be handed a binding index disguised as
            // one -- the same shape `hash_entry` and `extension_entry`
            // already use (CAND-R2-INF-DEC-03-R3-F3-R1-L2).
            return Err(Error::Offset {
                section: "bindings",
                offset: u64::from(index),
            });
        }
        let base = self.header.span(Section::Bindings).offset as usize;
        // Checked arithmetic throughout: `(index + 1) * 8` in `usize`
        // wraps on a 32-bit target for a near-`u32::MAX` count and would
        // panic in a debug build, so a broken `Validated` invariant must
        // report, never wrap or panic.
        let row = (index as usize).checked_add(1).ok_or(Error::Offset {
            section: "bindings",
            offset: u64::from(index),
        })?;
        let offset = base
            .checked_add(row.checked_mul(8).ok_or(Error::Offset {
                section: "bindings",
                offset: u64::from(index),
            })?)
            .ok_or(Error::Offset {
                section: "bindings",
                offset: u64::from(index),
            })?;
        let end = offset.checked_add(8).ok_or(Error::Offset {
            section: "bindings",
            offset: offset as u64,
        })?;
        // `validate_layout` proved the table is inside the buffer, so this
        // is defence in depth: a validator gap must report `Error::Offset`,
        // never read past the section end.
        if end > self.ends[Section::Bindings as usize] as usize {
            return Err(Error::Offset {
                section: "bindings",
                offset: offset as u64,
            });
        }
        let name = read_u32(self.buf, offset)?;
        let node = read_u32(self.buf, offset + 4)?;
        if node >= self.node_count() {
            return Err(Error::NodeRef(node));
        }
        Ok((name, NodeId(node)))
    }

    fn check_bindings(&self) -> Result<()> {
        let count = self.header.span(Section::Bindings).count;
        if count == 0 {
            return Err(Error::Offset {
                section: "bindings",
                offset: self.header.span(Section::Bindings).offset as u64,
            });
        }
        let base = self.header.span(Section::Bindings).offset as usize;
        // Checked arithmetic throughout: `base + 4` in `usize` wraps on a
        // 32-bit target for a near-`usize::MAX` section offset and would
        // panic in a debug build, so a broken `Validated` invariant must
        // report, never wrap or panic -- the same shape `bindings` and
        // `binding_entry` already use (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F2).
        let node = base.checked_add(4).ok_or(Error::Offset {
            section: "bindings",
            offset: base as u64,
        })?;
        let end = node.checked_add(4).ok_or(Error::Offset {
            section: "bindings",
            offset: node as u64,
        })?;
        // `validate_layout` proved the table is inside the buffer, so this
        // is defence in depth: a validator gap must report `Error::Offset`,
        // never read past the section end.
        if end > self.ends[Section::Bindings as usize] as usize {
            return Err(Error::Offset {
                section: "bindings",
                offset: node as u64,
            });
        }
        if read_u32(self.buf, node)? != 0 {
            return Err(Error::ReservedNonZero {
                section: "bindings",
                offset: node as u64,
            });
        }
        if count > self.limits.max_bindings {
            return Err(Error::Limit {
                kind: "bindings",
                limit: self.limits.max_bindings as u64,
            });
        }
        let mut previous: Option<&str> = None;
        for (name, _) in self.bindings()? {
            if let Some(previous) = previous {
                if previous >= name {
                    return Err(Error::DuplicateBinding);
                }
            }
            previous = Some(name);
        }
        Ok(())
    }

    // ---- checks -------------------------------------------------------

    fn check_strings(&self) -> Result<()> {
        let count = self.header.span(Section::Strings).count;
        if count == 0 {
            return Ok(());
        }
        let limits = self.limits_snapshot();
        if count > limits.max_strings {
            return Err(Error::Limit {
                kind: "strings",
                limit: limits.max_strings as u64,
            });
        }
        let table = self.header.span(Section::Strings).offset as u64;
        let heap_len = self.string_heap_len();
        if heap_len as u64 > limits.max_string_bytes as u64 {
            return Err(Error::Limit {
                kind: "string bytes",
                limit: limits.max_string_bytes as u64,
            });
        }
        // `table + (count + 1) * 4 + heap_len` fits the image (section_end checked
        // it); computing in u64 keeps a 32-bit target from wrapping.
        let heap = table
            .checked_add((count as u64 + 1).checked_mul(4).ok_or(Error::Count {
                field: "strings",
                value: count as u64,
            })?)
            .ok_or(Error::Count {
                field: "strings",
                value: count as u64,
            })?;
        let heap_end = heap.checked_add(heap_len as u64).ok_or(Error::Count {
            field: "strings",
            value: count as u64,
        })?;
        if heap_end > self.ends[Section::Strings as usize] {
            return Err(Error::Offset {
                section: "strings",
                offset: table,
            });
        }
        let mut previous: Option<&[u8]> = None;
        let mut last_end = 0u32;
        for id in 0..count {
            let entry = table + id as u64 * 4;
            let start = read_u32(
                self.buf,
                usize::try_from(entry).map_err(|_| Error::Count {
                    field: "strings",
                    value: id as u64,
                })?,
            )?;
            let end = read_u32(
                self.buf,
                usize::try_from(entry + 4).map_err(|_| Error::Count {
                    field: "strings",
                    value: id as u64,
                })?,
            )?;
            if start != last_end || end < start || end > heap_len {
                return Err(Error::Offset {
                    section: "strings",
                    offset: heap + start as u64,
                });
            }
            last_end = end;
            let bytes = &self.buf[(heap + start as u64) as usize..(heap + end as u64) as usize];
            std::str::from_utf8(bytes).map_err(|_| Error::Utf8 {
                offset: heap + start as u64,
            })?;
            if let Some(previous) = previous {
                if previous >= bytes {
                    return Err(Error::Offset {
                        section: "strings",
                        offset: heap + start as u64,
                    });
                }
            }
            previous = Some(bytes);
        }
        if last_end != heap_len {
            return Err(Error::Offset {
                section: "strings",
                offset: heap + last_end as u64,
            });
        }
        Ok(())
    }

    fn check_units(&self, limits: Limits) -> Result<()> {
        let count = self.header.span(Section::Units).count;
        if count > limits.max_units {
            return Err(Error::Limit {
                kind: "units",
                limit: limits.max_units as u64,
            });
        }
        let mut previous: Option<(u32, u32)> = None;
        for id in 0..count {
            let offset = self.header.span(Section::Units).offset as usize + id as usize * 8;
            let disc = read_u32(self.buf, offset)?;
            let name = read_u32(self.buf, offset + 4)?;
            if disc == UNIT_NAMED {
                if name >= self.header.span(Section::Strings).count {
                    return Err(Error::UnitRef(name));
                }
                let name_str = self.string(name)?;
                if name_str.is_empty() {
                    return Err(Error::UnitRef(name));
                }
                // A named unit that spells a built-in name is reserved
                // (INF-UNIT-03 §4.7): the spelling must never survive a
                // round trip, or a peer could read it as the built-in.
                if UnitTag::is_builtin_name(name_str) {
                    return Err(Error::UnitRef(name));
                }
            } else {
                if UnitTag::from_discriminant(disc).is_none() {
                    return Err(Error::UnknownUnit(disc));
                }
                if name != 0 {
                    return Err(Error::UnitRef(name));
                }
            }
            if let Some(previous) = previous {
                if previous >= (disc, name) {
                    return Err(Error::Offset {
                        section: "units",
                        offset: offset as u64,
                    });
                }
            }
            previous = Some((disc, name));
        }
        Ok(())
    }

    fn check_types(&self, limits: Limits, aux_used: &mut [bool]) -> Result<()> {
        let count = self.header.span(Section::Types).count;
        if count > limits.max_types {
            return Err(Error::Limit {
                kind: "types",
                limit: limits.max_types as u64,
            });
        }
        let aux_count = self.header.span(Section::Aux).count;
        // The canonical order of the type table is by semantic content
        // `(code, aux entries)`: that is what canonicalization sorts and
        // deduplicates on. Ordering by the table's (start, len) would let two
        // byte images that decode to one module both validate.
        let mut previous: Option<(u32, Vec<(u32, u32)>)> = None;
        for id in 0..count {
            let offset = self.header.span(Section::Types).offset as usize + id as usize * 16;
            let code = read_u32(self.buf, offset)?;
            let flags = read_u32(self.buf, offset + 4)?;
            let start = read_u32(self.buf, offset + 8)?;
            let len = read_u32(self.buf, offset + 12)?;
            if code > 11 {
                return Err(Error::Type {
                    id,
                    reason: "unknown type code",
                });
            }
            if code != 7 && flags != 0 {
                return Err(Error::Type {
                    id,
                    reason: "flags on a non-table type",
                });
            }
            if code == 7 && flags > 1 {
                return Err(Error::Type {
                    id,
                    reason: "table closed flag must be 0 or 1",
                });
            }
            if code == 7 && len != 1 {
                // A table type carries exactly one aux entry (`AUX_TYPE_TABLE`) and
                // its flag must agree with it; otherwise one module has two byte
                // images, one of them hiding a byte inside the content hash.
                return Err(Error::Type {
                    id,
                    reason: "table type needs exactly one aux entry",
                });
            }
            if start > aux_count || len > aux_count - start {
                return Err(Error::Type {
                    id,
                    reason: "aux range out of bounds",
                });
            }
            let mut entries: Vec<(u32, u32)> = Vec::with_capacity(len as usize);
            let mut previous_member: Option<&str> = None;
            for index in start..start + len {
                let (tag, value) = self.aux(index)?;
                if let Some(used) = aux_used.get_mut(index as usize) {
                    if *used {
                        // Two references to one entry: the image is not canonical
                        // and the shared bytes carry data no decoder reads twice.
                        return Err(Error::Type {
                            id,
                            reason: "aux entry referenced twice",
                        });
                    }
                    *used = true;
                }
                entries.push((tag, value));
                match (code, tag) {
                    (8, crate::layout::AUX_TYPE_ENUM_ITEM) => {
                        if value >= self.header.span(Section::Strings).count {
                            return Err(Error::StringRef(value));
                        }
                        // Canonicalization sorts an enum's members by their
                        // text, so an unsorted pair would validate and then
                        // re-encode to a different image.
                        let member = self.string(value)?;
                        if let Some(previous) = previous_member {
                            if previous > member {
                                return Err(Error::Type {
                                    id,
                                    reason: "enum members are not in canonical order",
                                });
                            }
                        }
                        previous_member = Some(member);
                    }
                    (7, crate::layout::AUX_TYPE_TABLE) => {
                        if value > 1 {
                            return Err(Error::Type {
                                id,
                                reason: "closed flag must be 0 or 1",
                            });
                        }
                    }
                    _ => {
                        return Err(Error::Type {
                            id,
                            reason: "unexpected aux record",
                        })
                    }
                }
            }
            if code == 8 && len == 0 {
                return Err(Error::Type {
                    id,
                    reason: "enum type without members",
                });
            }
            if code == 7 && entries[0] != (crate::layout::AUX_TYPE_TABLE, flags) {
                return Err(Error::Type {
                    id,
                    reason: "table closed flag disagrees with its aux entry",
                });
            }
            let current = (code, entries);
            if let Some(previous) = &previous {
                // Strictly ascending by content: equal content is a duplicate
                // (the encoder deduplicates) and a smaller one is out of order.
                if *previous >= current {
                    return Err(Error::Type {
                        id,
                        reason: "type table is not in canonical order",
                    });
                }
            }
            previous = Some(current);
        }
        Ok(())
    }

    fn check_numbers(&self) -> Result<()> {
        let count = self.header.span(Section::Numbers).count;
        let base = self.header.span(Section::Numbers).offset as usize;
        let mut previous: Option<i64> = None;
        for index in 0..count {
            let value = read_u64(self.buf, base + index as usize * 8)? as i64;
            if let Some(previous) = previous {
                if previous >= value {
                    return Err(Error::Offset {
                        section: "numbers",
                        offset: (base + index as usize * 8) as u64,
                    });
                }
            }
            previous = Some(value);
        }
        Ok(())
    }

    fn check_hashes(&self) -> Result<()> {
        let count = self.header.span(Section::Hashes).count;
        if count > self.limits.max_hashes {
            return Err(Error::Limit {
                kind: "hashes",
                limit: self.limits.max_hashes as u64,
            });
        }
        let base = self.header.span(Section::Hashes).offset as usize;
        let mut previous: Option<[u8; 32]> = None;
        for index in 0..count {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(
                &self.buf[base + index as usize * 32..base + (index as usize + 1) * 32],
            );
            if let Some(previous) = previous {
                if previous >= hash {
                    return Err(Error::Offset {
                        section: "hashes",
                        offset: (base + index as usize * 32) as u64,
                    });
                }
            }
            previous = Some(hash);
        }
        Ok(())
    }

    fn check_secrets(&self, limits: Limits) -> Result<()> {
        let count = self.header.span(Section::Secrets).count;
        if count > limits.max_secrets {
            return Err(Error::Limit {
                kind: "secrets",
                limit: limits.max_secrets as u64,
            });
        }
        let table = self.header.span(Section::Secrets).offset as u64;
        let heap = table + count as u64 * 8;
        let end = self.ends[Section::Secrets as usize];
        let mut cursor = 0u32;
        for id in 0..count {
            let entry = table + id as u64 * 8;
            let off = read_u32(
                self.buf,
                usize::try_from(entry).map_err(|_| Error::SecretEntry(id))?,
            )?;
            let len = read_u32(
                self.buf,
                usize::try_from(entry + 4).map_err(|_| Error::SecretEntry(id))?,
            )?;
            // u64 arithmetic: a 32-bit target used to wrap `heap + off + len` and
            // then slice out of bounds (a panic, not a refusal).
            let payload_end = heap
                .checked_add(off as u64)
                .and_then(|start| start.checked_add(len as u64))
                .ok_or(Error::SecretEntry(id))?;
            if off != cursor || payload_end > end {
                return Err(Error::SecretEntry(id));
            }
            cursor = cursor.checked_add(len).ok_or(Error::SecretEntry(id))?;
        }
        if cursor as u64 > limits.max_secret_bytes as u64 {
            return Err(Error::Limit {
                kind: "secret bytes",
                limit: limits.max_secret_bytes as u64,
            });
        }
        Ok(())
    }

    fn check_blobs(&self, limits: Limits) -> Result<()> {
        let count = self.header.span(Section::Blobs).count;
        if count > limits.max_blobs {
            return Err(Error::Limit {
                kind: "blobs",
                limit: limits.max_blobs as u64,
            });
        }
        let table = self.header.span(Section::Blobs).offset as u64;
        let heap = table + count as u64 * BLOB_ENTRY_SIZE as u64;
        let end = self.ends[Section::Blobs as usize];
        let mut cursor = 0u32;
        let mut previous: Option<([u8; 32], u32, u32)> = None;
        for id in 0..count {
            let offset = table + id as u64 * BLOB_ENTRY_SIZE as u64;
            let at = usize::try_from(offset).map_err(|_| Error::Blob {
                id,
                reason: "blob entry offset does not fit the address space",
            })?;
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&self.buf[at..at + 32]);
            let off = read_u32(self.buf, at + 32)?;
            let len = read_u32(self.buf, at + 36)?;
            let payload_end = heap
                .checked_add(off as u64)
                .and_then(|start| start.checked_add(len as u64))
                .ok_or(Error::Blob {
                    id,
                    reason: "payload range overflows",
                })?;
            if off != cursor || payload_end > end {
                return Err(Error::Blob {
                    id,
                    reason: "payload out of range",
                });
            }
            // Verify the payload once, here. The node check used to re-hash the
            // same payload for every node that referenced it, so N nodes sharing a
            // large blob forced N hashes of it.
            // A materialised payload hashes to its bytes, including the empty
            // payload: an entry with length zero and a wrong hash would pass a
            // `if len != 0` guard and re-encode differently. A detached blob
            // (no payload flag) may carry any declared hash, so this check
            // cannot live here; the node arm verifies the empty case.
            if len != 0 {
                let payload = &self.buf[(heap + off as u64) as usize..payload_end as usize];
                let mut hasher = blake3::Hasher::new();
                hasher.update(payload);
                if hasher.finalize().as_bytes() != &hash {
                    return Err(Error::Blob {
                        id,
                        reason: "payload hash mismatch",
                    });
                }
            }
            cursor = cursor.checked_add(len).ok_or(Error::Blob {
                id,
                reason: "payload heap overflows",
            })?;
            if let Some(previous) = previous {
                if previous >= (hash, off, len) {
                    return Err(Error::Blob {
                        id,
                        reason: "blob entries are not sorted",
                    });
                }
            }
            previous = Some((hash, off, len));
        }
        if cursor > limits.max_blob_bytes {
            return Err(Error::Limit {
                kind: "blob bytes",
                limit: limits.max_blob_bytes as u64,
            });
        }
        Ok(())
    }

    fn check_nodes(&self, limits: Limits, aux_used: &mut [bool]) -> Result<()> {
        let count = self.node_count();
        if count > limits.max_nodes {
            return Err(Error::Limit {
                kind: "nodes",
                limit: limits.max_nodes as u64,
            });
        }
        let child_count = self.header.span(Section::Children).count;
        let field_count = self.header.span(Section::Fields).count;
        let part_count = self.header.span(Section::Parts).count;
        let string_count = self.header.span(Section::Strings).count;
        let unit_count = self.header.span(Section::Units).count;
        let type_count = self.header.span(Section::Types).count;
        let aux_count = self.header.span(Section::Aux).count;
        let blob_count = self.header.span(Section::Blobs).count;
        let secret_count = self.header.span(Section::Secrets).count;
        // The three range tables are packed sequentially in node order: each
        // node's range starts where the previous one ended. Enforcing that here
        // bounds the total work by the section size (a wide alias used to make
        // the validator iterate `nodes x table` entries) and closes the holes and
        // overlaps that a canonical image never has.
        let mut next_children = 0u64;
        let mut next_fields = 0u64;
        let mut next_parts = 0u64;
        // Secret entries are packed in node order, exactly like the range
        // tables: an image that aliases one entry from two nodes and leaves
        // another unreferenced carries bytes no node names (a covert carrier
        // that survived structural validation, cross-cutting pass 1, #3).
        let mut next_secret = 0u64;
        for index in 0..count {
            let id = NodeId(index);
            let rec = self.node(id)?;
            if rec.kind > 24 {
                return Err(Error::Node {
                    id: index,
                    reason: "unknown node kind",
                });
            }
            if rec.flags & !NODE_FLAG_KNOWN != 0 {
                return Err(Error::Node {
                    id: index,
                    reason: "reserved node flag set",
                });
            }
            let node = |value: u64| -> Result<()> {
                if value >= count as u64 {
                    Err(Error::NodeRef(value as u32))
                } else {
                    Ok(())
                }
            };
            let range = |start: u64, len: u64, total: u32, what: &'static str| -> Result<()> {
                if start > total as u64 || len > total as u64 - start {
                    return Err(Error::Node {
                        id: index,
                        reason: what,
                    });
                }
                Ok(())
            };
            let packed =
                |start: u64, len: u64, next: &mut u64, field: &'static str| -> Result<()> {
                    if start != *next {
                        // A hole before the range, an overlap with a previous node, or
                        // an out-of-order range: all non-canonical and all hidden data.
                        return Err(Error::Count {
                            field,
                            value: start,
                        });
                    }
                    *next = next
                        .checked_add(len)
                        .ok_or(Error::Count { field, value: len })?;
                    Ok(())
                };
            let string = |value: u32| -> Result<()> {
                if value >= string_count {
                    Err(Error::StringRef(value))
                } else {
                    Ok(())
                }
            };
            let zero = |what: &'static str| -> Result<()> {
                if rec.aux != 0 || rec.a != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                    return Err(Error::Node {
                        id: index,
                        reason: what,
                    });
                }
                Ok(())
            };
            match rec.kind {
                0 => zero("unused fields in Null node")?,
                1 => {
                    if rec.a > 1 || rec.aux != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "invalid Bool node",
                        });
                    }
                }
                2 => {
                    if rec.aux != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Int node",
                        });
                    }
                }
                3 => {
                    let value = f64::from_bits(rec.a);
                    if rec.aux != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Float node",
                        });
                    }
                    if value.is_nan() && !crate::canonical::is_canonical_nan(value) {
                        return Err(Error::Node {
                            id: index,
                            reason: "non-canonical NaN",
                        });
                    }
                    if value == 0.0 && value.is_sign_negative() {
                        return Err(Error::Node {
                            id: index,
                            reason: "negative zero must be canonicalized",
                        });
                    }
                }
                4 | 13 => {
                    string(rec.aux)?;
                    if rec.a != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in string node",
                        });
                    }
                }
                5 => {
                    if rec.aux != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Duration node",
                        });
                    }
                }
                6 => {
                    node(rec.aux as u64)?;
                    if rec.a >= unit_count as u64 {
                        return Err(Error::UnitRef(rec.a as u32));
                    }
                    if rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Quantity node",
                        });
                    }
                }
                7 => {
                    range(rec.a, rec.b, child_count, "array range out of bounds")?;
                    packed(rec.a, rec.b, &mut next_children, "children")?;
                    if rec.aux != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Array node",
                        });
                    }
                    for offset in rec.a..rec.a + rec.b {
                        let child = self.child(offset as u32)?;
                        node(child as u64)?;
                    }
                }
                8 | 20 => {
                    range(rec.a, rec.b, field_count, "field range out of bounds")?;
                    packed(rec.a, rec.b, &mut next_fields, "fields")?;
                    if rec.aux != 0 || rec.c != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in table node",
                        });
                    }
                    if rec.kind == 8 && rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "flags on a data table",
                        });
                    }
                    if rec.kind == 20 && rec.flags & !NODE_FLAG_0 != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unknown schema-table flag",
                        });
                    }
                    let mut previous: Option<u32> = None;
                    for offset in rec.a..rec.a + rec.b {
                        let (name, node_id) = self.field(offset as u32)?;
                        string(name)?;
                        node(node_id.0 as u64)?;
                        if let Some(previous) = previous {
                            if previous == name {
                                return Err(Error::DuplicateField { node: index });
                            }
                            if previous > name {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "table fields not sorted by key",
                                });
                            }
                        }
                        previous = Some(name);
                    }
                }
                9 => {
                    if rec.a != next_secret || rec.a >= secret_count as u64 {
                        return Err(Error::SecretEntry(rec.a as u32));
                    }
                    next_secret += 1;
                    if rec.aux != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Secret node",
                        });
                    }
                }
                10 | 11 | 21 => {
                    node(rec.a)?;
                    if rec.aux != 0 || rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in reference node",
                        });
                    }
                }
                12 => {
                    string(rec.aux)?;
                    if rec.a != u32::MAX as u64 {
                        node(rec.a)?;
                    }
                    if rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Env node",
                        });
                    }
                }
                14 => {
                    range(rec.a, rec.b, part_count, "part range out of bounds")?;
                    packed(rec.a, rec.b, &mut next_parts, "parts")?;
                    if rec.aux != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Interpolate node",
                        });
                    }
                    for offset in rec.a..rec.a + rec.b {
                        let (tag, value) = self.part(offset as u32)?;
                        match tag {
                            crate::layout::PART_LITERAL => string(value)?,
                            crate::layout::PART_EXPR => node(value as u64)?,
                            _ => {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "unknown interpolation part tag",
                                })
                            }
                        }
                    }
                }
                15 => {
                    if crate::ir::BinOp::from_code(rec.aux).is_none() {
                        return Err(Error::Node {
                            id: index,
                            reason: "unknown binary operator",
                        });
                    }
                    node(rec.a)?;
                    node(rec.b)?;
                    if rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Binary node",
                        });
                    }
                }
                16 => {
                    if crate::ir::UnOp::from_code(rec.aux).is_none() {
                        return Err(Error::Node {
                            id: index,
                            reason: "unknown unary operator",
                        });
                    }
                    node(rec.a)?;
                    if rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Unary node",
                        });
                    }
                }
                17 => {
                    node(rec.a)?;
                    if rec.aux > crate::layout::CONSTRAINT_KIND_CUSTOM {
                        return Err(Error::Node {
                            id: index,
                            reason: "unknown constraint kind",
                        });
                    }
                    range(rec.b, rec.c, aux_count, "constraint aux out of range")?;
                    if rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "flags on a constraint node",
                        });
                    }
                    let mut seen_kinds = Vec::new();
                    let mut bounds: Option<(i64, i64)> = None;
                    let mut previous_enum: Option<&str> = None;
                    for offset in rec.b..rec.b + rec.c {
                        if let Some(used) = aux_used.get_mut(offset as usize) {
                            if *used {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "aux entry referenced twice",
                                });
                            }
                            *used = true;
                        }
                        let (tag, value) = self.aux(offset as u32)?;
                        seen_kinds.push(tag);
                        match tag {
                            crate::layout::AUX_CONSTRAINT_MIN
                            | crate::layout::AUX_CONSTRAINT_MAX => {
                                if value >= self.header.span(Section::Numbers).count {
                                    return Err(Error::Node {
                                        id: index,
                                        reason: "constraint bound out of range",
                                    });
                                }
                                let bound = self.number(value)?;
                                if tag == crate::layout::AUX_CONSTRAINT_MIN {
                                    let max = bounds.map(|(_, max)| max).unwrap_or(i64::MAX);
                                    bounds = Some((bound, max));
                                } else {
                                    let min = bounds.map(|(min, _)| min).unwrap_or(i64::MIN);
                                    bounds = Some((min, bound));
                                }
                            }
                            crate::layout::AUX_CONSTRAINT_ENUM_ITEM => {
                                // Canonicalization sorts an enum constraint's
                                // items by their text, so an unsorted pair
                                // would validate and then re-encode to a
                                // different image.
                                let item = self.string(value)?;
                                if let Some(previous) = previous_enum {
                                    if previous > item {
                                        return Err(Error::Node {
                                            id: index,
                                            reason:
                                                "enum constraint items are not in canonical order",
                                        });
                                    }
                                }
                                previous_enum = Some(item);
                            }
                            crate::layout::AUX_CONSTRAINT_PATTERN
                            | crate::layout::AUX_CONSTRAINT_CUSTOM => string(value)?,
                            _ => {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "unknown constraint aux tag",
                                })
                            }
                        }
                    }
                    if rec.aux == crate::layout::CONSTRAINT_KIND_MIN_MAX {
                        // The tags are ordered MIN then MAX; the *values* must
                        // also be. A reversed pair decodes to min > max, which
                        // the IR rejects, so the wire must reject it too.
                        if let Some((min, max)) = bounds {
                            if min > max {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "min bound exceeds max",
                                });
                            }
                        }
                    }
                    let ascending = seen_kinds.windows(2).all(|pair| pair[0] < pair[1]);
                    let expected_matches = match rec.aux {
                        // The encoder writes min then max; a duplicate or a
                        // reversed pair decodes to the same value and re-encodes
                        // differently, which would give two hashes for one module.
                        crate::layout::CONSTRAINT_KIND_MIN_MAX => {
                            ascending
                                && seen_kinds.iter().all(|tag| {
                                    *tag == crate::layout::AUX_CONSTRAINT_MIN
                                        || *tag == crate::layout::AUX_CONSTRAINT_MAX
                                })
                        }
                        crate::layout::CONSTRAINT_KIND_ENUM => seen_kinds
                            .iter()
                            .all(|tag| *tag == crate::layout::AUX_CONSTRAINT_ENUM_ITEM),
                        crate::layout::CONSTRAINT_KIND_PATTERN => {
                            seen_kinds == [crate::layout::AUX_CONSTRAINT_PATTERN]
                        }
                        crate::layout::CONSTRAINT_KIND_ODD => seen_kinds.is_empty(),
                        _ => seen_kinds == [crate::layout::AUX_CONSTRAINT_CUSTOM],
                    };
                    if !expected_matches {
                        return Err(Error::Node {
                            id: index,
                            reason: "constraint payload does not match its kind",
                        });
                    }
                    if rec.aux == crate::layout::CONSTRAINT_KIND_ENUM && rec.c == 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "empty enum constraint",
                        });
                    }
                }
                18 => {
                    if rec.aux > crate::layout::PATCH_KIND_RENAME {
                        return Err(Error::Node {
                            id: index,
                            reason: "unknown patch kind",
                        });
                    }
                    range(rec.b, rec.c, aux_count, "patch aux out of range")?;
                    if rec.a != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Patch node",
                        });
                    }
                    let mut tags = Vec::new();
                    for offset in rec.b..rec.b + rec.c {
                        if let Some(used) = aux_used.get_mut(offset as usize) {
                            if *used {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "aux entry referenced twice",
                                });
                            }
                            *used = true;
                        }
                        let (tag, value) = self.aux(offset as u32)?;
                        tags.push(tag);
                        match tag {
                            crate::layout::AUX_PATCH_PATH | crate::layout::AUX_PATCH_RENAME_TO => {
                                string(value)?
                            }
                            crate::layout::AUX_PATCH_VALUE => node(value as u64)?,
                            _ => {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "unknown patch aux tag",
                                })
                            }
                        }
                    }
                    let ok = match rec.aux {
                        crate::layout::PATCH_KIND_SET => {
                            tags == [
                                crate::layout::AUX_PATCH_PATH,
                                crate::layout::AUX_PATCH_VALUE,
                            ]
                        }
                        crate::layout::PATCH_KIND_REMOVE => tags == [crate::layout::AUX_PATCH_PATH],
                        _ => {
                            tags == [
                                crate::layout::AUX_PATCH_PATH,
                                crate::layout::AUX_PATCH_RENAME_TO,
                            ]
                        }
                    };
                    if !ok {
                        return Err(Error::Node {
                            id: index,
                            reason: "patch payload does not match its kind",
                        });
                    }
                }
                19 => {
                    if rec.aux >= type_count {
                        return Err(Error::Type {
                            id: rec.aux,
                            reason: "schema field references a missing type",
                        });
                    }
                    range(rec.b, rec.c, aux_count, "schema aux out of range")?;
                    if rec.a != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in SchemaField node",
                        });
                    }
                    let mut previous_tag: Option<u32> = None;
                    for offset in rec.b..rec.b + rec.c {
                        if let Some(used) = aux_used.get_mut(offset as usize) {
                            if *used {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "aux entry referenced twice",
                                });
                            }
                            *used = true;
                        }
                        let (tag, value) = self.aux(offset as u32)?;
                        if let Some(previous) = previous_tag {
                            if tag <= previous {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "schema aux tags are not strictly ascending",
                                });
                            }
                        }
                        previous_tag = Some(tag);
                        match tag {
                            crate::layout::AUX_SCHEMA_MIN
                            | crate::layout::AUX_SCHEMA_MAX
                            | crate::layout::AUX_SCHEMA_MIN_LEN
                            | crate::layout::AUX_SCHEMA_MAX_LEN
                            | crate::layout::AUX_SCHEMA_PATTERN
                            | crate::layout::AUX_SCHEMA_DEFAULT => node(value as u64)?,
                            crate::layout::AUX_SCHEMA_DEPRECATED => string(value)?,
                            _ => {
                                return Err(Error::Node {
                                    id: index,
                                    reason: "unknown schema aux tag",
                                })
                            }
                        }
                    }
                }
                22 => {
                    if rec.aux > 2 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unknown semantic tag",
                        });
                    }
                    node(rec.a)?;
                    if rec.b != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in Semantic node",
                        });
                    }
                }
                23 => {
                    if rec.a >= blob_count as u64 {
                        return Err(Error::Blob {
                            id: rec.a as u32,
                            reason: "node references a missing blob",
                        });
                    }
                    string(rec.aux)?;
                    if rec.c != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused field in Blob node",
                        });
                    }
                    if rec.flags & !(NODE_FLAG_0 | NODE_FLAG_1) != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unknown blob flag",
                        });
                    }
                    let (hash, _, len) = self.blob_entry(rec.a as u32)?;
                    let tainted = rec.flags & NODE_FLAG_0 != 0;
                    let has_payload = rec.flags & NODE_FLAG_1 != 0;
                    if tainted && has_payload {
                        return Err(Error::Blob {
                            id: rec.a as u32,
                            reason: "tainted blob must not carry a payload",
                        });
                    }
                    let size = rec.b;
                    // A detached blob (identity without bytes) may declare its full
                    // size; that claim is part of the module, so it is held to the
                    // same ceiling as a materialised payload. Otherwise a node could
                    // assert a size no consumer could ever allocate.
                    if size > limits.max_blob_bytes as u64 {
                        return Err(Error::Limit {
                            kind: "blob size",
                            limit: limits.max_blob_bytes as u64,
                        });
                    }
                    // The payload's hash is verified once per entry in
                    // `check_blobs`; here only the node's view of it is checked.
                    if has_payload {
                        if len as u64 != size {
                            return Err(Error::Blob {
                                id: rec.a as u32,
                                reason: "payload length disagrees with size",
                            });
                        }
                        if size == 0 && blake3::hash(&[]).as_bytes() != &hash {
                            return Err(Error::Blob {
                                id: rec.a as u32,
                                reason: "empty payload hash mismatch",
                            });
                        }
                    } else if len != 0 {
                        return Err(Error::Blob {
                            id: rec.a as u32,
                            reason: "payload present without the flag",
                        });
                    }
                }
                24 => {
                    node(rec.a)?;
                    node(rec.b)?;
                    if rec.aux != 0 || rec.c != 0 || rec.flags != 0 {
                        return Err(Error::Node {
                            id: index,
                            reason: "unused fields in ContentAddressed node",
                        });
                    }
                }
                _ => unreachable!("kind checked above"),
            }
        }
        for (field, next, total) in [
            ("children", next_children, child_count),
            ("fields", next_fields, field_count),
            ("parts", next_parts, part_count),
        ] {
            if next != total as u64 {
                return Err(Error::Count { field, value: next });
            }
        }
        // Every secret entry is named by exactly one node, in order: a trailing
        // entry no node references is secret bytes the decoder never reports.
        if next_secret != secret_count as u64 {
            return Err(Error::SecretEntry(next_secret.min(u32::MAX as u64) as u32));
        }
        Ok(())
    }

    fn check_fields(&self) -> Result<()> {
        let count = self.header.span(Section::Fields).count;
        let base = self.header.span(Section::Fields).offset as usize;
        for index in 0..count {
            let offset = base + index as usize * FIELD_SIZE;
            if read_u32(self.buf, offset + 4)? != 0 || read_u32(self.buf, offset + 12)? != 0 {
                return Err(Error::ReservedNonZero {
                    section: "fields",
                    offset: (offset + 4) as u64,
                });
            }
        }
        Ok(())
    }

    fn check_parts(&self) -> Result<()> {
        let count = self.header.span(Section::Parts).count;
        let base = self.header.span(Section::Parts).offset as usize;
        for index in 0..count {
            let tag = read_u32(self.buf, base + index as usize * 8)?;
            if tag > crate::layout::PART_EXPR {
                return Err(Error::Part {
                    index,
                    reason: "unknown part tag",
                });
            }
        }
        Ok(())
    }

    fn check_edges(&self) -> Result<()> {
        let count = self.header.span(Section::Edges).count;
        let node_count = self.node_count();
        let base = self.header.span(Section::Edges).offset as usize;
        // Pass 1 — streaming order/range check, O(1) memory. The stored table
        // is read back from the buffer for the comparison below, so no `edges`
        // Vec is built at all (INF-06): the old code held the whole table
        // (up to 16M x 8 B = 128 MiB) beside the derived set.
        let mut previous: Option<(u32, u32)> = None;
        for index in 0..count {
            let from = read_u32(self.buf, base + index as usize * 8)?;
            let to = read_u32(self.buf, base + index as usize * 8 + 4)?;
            // Range first: `(u32::MAX, u32::MAX)` is a forged row, not a cycle,
            // and a caller that alerts on `infinity/edge` must see it.
            if from >= node_count || to >= node_count {
                return Err(Error::Edge { from, to });
            }
            if from == to {
                // A node that depends on itself is a cycle, and the contract for
                // a cycle names the node.
                return Err(Error::Cycle { node: from });
            }
            if let Some(previous) = previous {
                if previous >= (from, to) {
                    return Err(Error::Edge { from, to });
                }
            }
            previous = Some((from, to));
        }
        // Pass 2 — the edge table must be exactly the derived graph: no extra
        // edges, no missing edges. This is what makes the graph unforgeable.
        // `derived` is the only Vec: one entry per distinct derived pair,
        // pre-sized to the stored count and capped at it. A valid image has
        // exactly `count` distinct derived pairs, and the per-node dedup
        // below makes `derived` duplicate-free by construction, so any push
        // past `count` proves the sets differ — fail fast with `EdgeSet`
        // instead of growing toward the total-reference bound (~56M entries,
        // ~448 MiB, plus a doubling realloc that holds ~800 MiB at once).
        // The per-node dedup is what makes the cap exact rather than
        // heuristic: two fields (or two array slots) of one node may name
        // the same child, and the set comparison dedups globally, so dropping
        // the per-node duplicates here changes the compared set not at all.
        // The pre-size is bounded by `validate_working_bytes`: `count * 8`
        // is one of its terms, so this allocation cannot exceed the budget.
        let mut derived: Vec<(u32, u32)> = Vec::with_capacity(count as usize);
        let mut scratch: Vec<u32> = Vec::new();
        for index in 0..node_count {
            let rec = self.node(NodeId(index))?;
            self.node_children_into(&rec, &mut scratch)?;
            scratch.sort_unstable();
            scratch.dedup();
            for child in &scratch {
                if derived.len() >= count as usize {
                    return Err(Error::EdgeSet);
                }
                derived.push((*child, index));
            }
        }
        derived.sort_unstable();
        // `derived` is duplicate-free by construction and the stored table is
        // strictly increasing (pass 1), so equal length plus element-wise
        // equality is set equality — compared against the table in the buffer.
        if derived.len() != count as usize {
            return Err(Error::EdgeSet);
        }
        for (index, (from, to)) in derived.iter().enumerate() {
            let stored_from = read_u32(self.buf, base + index * 8)?;
            let stored_to = read_u32(self.buf, base + index * 8 + 4)?;
            if *from != stored_from || *to != stored_to {
                return Err(Error::EdgeSet);
            }
        }
        Ok(())
    }

    /// Node references in canonical order, written into a reusable buffer.
    ///
    /// Validation walks every node three times (nodes, edges, reachability); a
    /// fresh `Vec` per node dominated the profile, so the hot paths reuse one
    /// scratch buffer per traversal.
    pub(crate) fn node_children_into(&self, rec: &NodeRec, out: &mut Vec<u32>) -> Result<()> {
        out.clear();
        match rec.kind {
            6 => out.push(rec.aux),
            7 => {
                for offset in rec.a..rec.a + rec.b {
                    out.push(self.child(offset as u32)?);
                }
            }
            8 | 20 => {
                for offset in rec.a..rec.a + rec.b {
                    out.push(self.field(offset as u32)?.1 .0);
                }
            }
            10 | 11 | 21 | 22 => out.push(rec.a as u32),
            12 => {
                if rec.a != u32::MAX as u64 {
                    out.push(rec.a as u32);
                }
            }
            14 => {
                for offset in rec.a..rec.a + rec.b {
                    let (tag, value) = self.part(offset as u32)?;
                    if tag == crate::layout::PART_EXPR {
                        out.push(value);
                    }
                }
            }
            15 => {
                out.push(rec.a as u32);
                out.push(rec.b as u32);
            }
            16 | 17 => out.push(rec.a as u32),
            18 => {
                for offset in rec.b..rec.b + rec.c {
                    let (tag, value) = self.aux(offset as u32)?;
                    if tag == crate::layout::AUX_PATCH_VALUE {
                        out.push(value);
                    }
                }
            }
            19 => {
                for offset in rec.b..rec.b + rec.c {
                    let (tag, value) = self.aux(offset as u32)?;
                    if tag != crate::layout::AUX_SCHEMA_DEPRECATED {
                        out.push(value);
                    }
                }
            }
            24 => {
                out.push(rec.a as u32);
                out.push(rec.b as u32);
            }
            _ => {}
        }
        Ok(())
    }

    /// Node references in canonical order for a record.
    pub(crate) fn node_children(&self, _index: u32, rec: &NodeRec) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        match rec.kind {
            6 => out.push(rec.aux),
            7 => {
                for offset in rec.a..rec.a + rec.b {
                    out.push(self.child(offset as u32)?);
                }
            }
            8 | 20 => {
                for offset in rec.a..rec.a + rec.b {
                    out.push(self.field(offset as u32)?.1 .0);
                }
            }
            10 | 11 | 21 | 22 => out.push(rec.a as u32),
            12 => {
                if rec.a != u32::MAX as u64 {
                    out.push(rec.a as u32);
                }
            }
            14 => {
                for offset in rec.a..rec.a + rec.b {
                    let (tag, value) = self.part(offset as u32)?;
                    if tag == crate::layout::PART_EXPR {
                        out.push(value);
                    }
                }
            }
            15 => {
                out.push(rec.a as u32);
                out.push(rec.b as u32);
            }
            16 => out.push(rec.a as u32),
            17 => out.push(rec.a as u32),
            18 => {
                for offset in rec.b..rec.b + rec.c {
                    let (tag, value) = self.aux(offset as u32)?;
                    if tag == crate::layout::AUX_PATCH_VALUE {
                        out.push(value);
                    }
                }
            }
            19 => {
                for offset in rec.b..rec.b + rec.c {
                    let (tag, value) = self.aux(offset as u32)?;
                    if tag != crate::layout::AUX_SCHEMA_DEPRECATED {
                        out.push(value);
                    }
                }
            }
            24 => {
                out.push(rec.a as u32);
                out.push(rec.b as u32);
            }
            _ => {}
        }
        Ok(out)
    }

    fn check_annotations(&self) -> Result<()> {
        let count = self.header.span(Section::Annotations).count;
        let node_count = self.node_count();
        let mut previous: Option<(u32, u32, u32, u32)> = None;
        for index in 0..count {
            let (node, kind, a, b) = self.annotation(index)?;
            if node >= node_count {
                return Err(Error::Annotation {
                    id: index,
                    reason: "annotation subject out of range",
                });
            }
            match kind {
                crate::layout::ANN_KIND_INTENT => {
                    if a >= self.header.span(Section::Strings).count || b != 0 {
                        return Err(Error::Annotation {
                            id: index,
                            reason: "invalid intent annotation",
                        });
                    }
                }
                crate::layout::ANN_KIND_CONSTRAINT => {
                    if a >= self.header.span(Section::Strings).count || b >= node_count {
                        return Err(Error::Annotation {
                            id: index,
                            reason: "invalid constraint annotation",
                        });
                    }
                }
                crate::layout::ANN_KIND_AI_IMMUTABLE => {
                    if a > 1 || b != 0 {
                        return Err(Error::Annotation {
                            id: index,
                            reason: "invalid immutability annotation",
                        });
                    }
                }
                _ => {
                    return Err(Error::Annotation {
                        id: index,
                        reason: "unknown annotation kind",
                    })
                }
            }
            if let Some(previous) = previous {
                if previous >= (node, kind, a, b) {
                    return Err(Error::Annotation {
                        id: index,
                        reason: "annotations not sorted",
                    });
                }
            }
            previous = Some((node, kind, a, b));
        }
        Ok(())
    }

    fn check_provenance(&self, limits: Limits) -> Result<()> {
        let len = self.header.span(Section::Provenance).count as usize;
        if len == 0 {
            return Ok(());
        }
        if len as u64 > u64::from(limits.max_prov_bytes) {
            return Err(Error::Limit {
                kind: "provenance bytes",
                limit: u64::from(limits.max_prov_bytes),
            });
        }
        let start = self.header.span(Section::Provenance).offset as usize;
        if len < PROV_HEADER_SIZE {
            return Err(Error::Provenance("block shorter than its header"));
        }
        let count = read_u32(self.buf, start + 4)?;
        if count > limits.max_prov_entries {
            return Err(Error::Limit {
                kind: "provenance entries",
                limit: limits.max_prov_entries as u64,
            });
        }
        if (count as usize)
            .checked_mul(PROV_ENTRY_SIZE)
            .and_then(|entries| PROV_HEADER_SIZE.checked_add(entries))
            .map(|needed| needed > len)
            .unwrap_or(true)
        {
            return Err(Error::Provenance("entry exceeds block"));
        }
        // `provenance()` materialises every key and text value. Count the bytes
        // that would allocate before doing it: many entries can share one long
        // string in the heap, and cloning it per entry is quadratic memory from a
        // small image.
        let mut projected: u64 = 0;
        // R2-INF-DEC-03 rework 2 (F2, MEDIUM): `provenance()` also clones
        // producer, model and tool, which may all reference one long string;
        // the projection used to sum only entry keys and `Text` values, so
        // three clones of one 64 MiB string projected 0 and materialised
        // 192 MiB under a 1 MiB working budget. Charge the three SID lengths
        // (header words [16, 20, 24], skipping `u32::MAX` = absent) up
        // front, and refuse here, so a zero-entry provenance is covered too.
        for offset in [16, 20, 24] {
            let id = read_u32(self.buf, start + offset)?;
            if id != u32::MAX {
                projected = projected.saturating_add(
                    self.string(id)
                        .map_err(|_| Error::Provenance("dangling provenance string"))?
                        .len() as u64,
                );
            }
        }
        if projected > limits.max_working_bytes {
            return Err(Error::Limit {
                kind: "provenance projection bytes",
                limit: limits.max_working_bytes,
            });
        }
        for index in 0..count as usize {
            let entry = index
                .checked_mul(PROV_ENTRY_SIZE)
                .and_then(|offset| offset.checked_add(PROV_HEADER_SIZE))
                .and_then(|offset| offset.checked_add(start))
                .ok_or(Error::Provenance("entry offset overflows"))?;
            let kind = read_u32(self.buf, entry)?;
            let key = self
                .string(read_u32(self.buf, entry + 4)?)
                .map_err(|_| Error::Provenance("dangling provenance string"))?;
            let value_len = if kind == 0 {
                self.string(read_u32(self.buf, entry + 8)?)
                    .map_err(|_| Error::Provenance("dangling provenance string"))?
                    .len() as u64
            } else {
                0
            };
            projected = projected
                .saturating_add(key.len() as u64)
                .saturating_add(value_len)
                // R2-INF-DEC-03 rework 2 (F2): each entry also materialises
                // one `ProvEntry` struct, charged at `size_of::<ProvEntry>()`, on push, so a flood of
                // zero-text entries (`Int`/`Flag`/`Hash`) projects its
                // structs too, not just its keys.
                .saturating_add(size_of::<ProvEntry>() as u64);
            // The ceiling is the working budget, not the total-bytes ceiling
            // (INF-06): this materialisation happens inside validation, so it
            // is part of the validator's transient — a projection between the
            // working budget and the total size used to allocate up to 1 GiB
            // here while the budget claimed 512 MiB. A caller that needs a
            // larger provenance projection raises `max_working_bytes`.
            if projected > limits.max_working_bytes {
                return Err(Error::Limit {
                    kind: "provenance projection bytes",
                    limit: limits.max_working_bytes,
                });
            }
        }
        let prov = self.provenance()?;
        if let Some(prov) = prov {
            let mut previous: Option<&str> = None;
            for entry in &prov.entries {
                if let Some(previous) = previous {
                    if previous >= entry.key.as_str() {
                        return Err(Error::Provenance("entries not sorted by key"));
                    }
                }
                previous = Some(entry.key.as_str());
            }
            if let Some(text) = &prov.producer {
                if text.is_empty() {
                    return Err(Error::Provenance("empty producer"));
                }
            }
        }
        Ok(())
    }

    /// Every heap has a byte ceiling except extensions -- until now
    /// (R2-INF-LAY-01). `check_blobs` refuses a blob heap past
    /// `max_blob_bytes` with kind `"blob bytes"`; this is the same shape for
    /// extensions: one payload past `max_extension_payload_bytes`, or the sum
    /// of all payloads past `max_extension_bytes`, is refused with kind
    /// `"extension bytes"`. Both refusals carry the same kind so the audit
    /// probe's expected `Err(Limit { kind: "extension bytes", ... })` holds
    /// for the single-payload and the split-dodge shape alike.
    fn check_extensions(&self, limits: Limits) -> Result<()> {
        let count = self.header.span(Section::Extensions).count;
        if count == 0 {
            return Ok(());
        }
        let start = self.header.span(Section::Extensions).offset as u64;
        let end = self.ends[Section::Extensions as usize];
        let dir_end = start + count as u64 * EXT_DIR_SIZE as u64;
        if dir_end > end {
            return Err(Error::Offset {
                section: "extensions",
                offset: start,
            });
        }
        let mut previous_tag: Option<u64> = None;
        let mut previous_end = dir_end;
        let mut total_extension_bytes: u64 = 0;
        for index in 0..count {
            // Read through `extension_entry()`: its checked arithmetic and
            // section-end bound replace this loop's unchecked `start +
            // index * 16` offset and `offset + 8` / `offset + 12` reads
            // (CAND-R2-INF-DEC-03-R3-F3-R1-L2-R1-F4-R1-F1). The
            // whole-directory `dir_end` check above still bounds the
            // directory as a whole; this routing is the per-entry
            // defence in depth.
            let (tag, payload_offset, payload_len) = self.extension_entry(index)?;
            let payload_offset = payload_offset as u64;
            let payload_len = payload_len as u64;
            if let Some(previous) = previous_tag {
                if previous >= tag {
                    return Err(Error::Extension {
                        tag,
                        reason: "extension tags not sorted",
                    });
                }
            }
            previous_tag = Some(tag);
            // Payloads are packed in tag order: the first starts right after the
            // directory and each later one starts at the next multiple of 8, so
            // there is no room for slack that a reader could not account for.
            let expected = align8(previous_end);
            if payload_offset != expected {
                return Err(Error::Extension {
                    tag,
                    reason: "payloads are not packed in tag order",
                });
            }
            for offset in previous_end..expected {
                if self.buf[offset as usize] != 0 {
                    return Err(Error::Padding { offset });
                }
            }
            let payload_end = payload_offset
                .checked_add(payload_len)
                .ok_or(Error::Extension {
                    tag,
                    reason: "payload length overflows",
                })?;
            if payload_end > end {
                return Err(Error::Extension {
                    tag,
                    reason: "payload out of range",
                });
            }
            // R2-INF-LAY-01: the per-payload ceiling. Checked after the
            // range check, so a length that runs past the section end still
            // reports "payload out of range" first; a well-formed but
            // oversized payload is refused here, before any decoding.
            if payload_len > limits.max_extension_payload_bytes as u64 {
                return Err(Error::Limit {
                    kind: "extension bytes",
                    limit: limits.max_extension_payload_bytes as u64,
                });
            }
            total_extension_bytes = total_extension_bytes.saturating_add(payload_len);
            previous_end = payload_end;
        }
        // `section_end` already reports the unaligned end of the last payload;
        // the padding up to `align8(end)` belongs to the inter-section gap and
        // is checked for zeroes by `validate_layout`.
        if previous_end != end {
            return Err(Error::Extension {
                tag: 0,
                reason: "extension section has trailing bytes",
            });
        }
        // R2-INF-LAY-01: the aggregate ceiling, last like `check_blobs`'
        // `cursor > limits.max_blob_bytes` check -- a structurally sound
        // image whose payloads sum past `max_extension_bytes` is refused
        // here, so many small payloads cannot dodge the per-payload cap.
        if total_extension_bytes > limits.max_extension_bytes as u64 {
            return Err(Error::Limit {
                kind: "extension bytes",
                limit: limits.max_extension_bytes as u64,
            });
        }
        Ok(())
    }

    /// Reject a dependency cycle with its own code.
    ///
    /// The depth ceiling would also stop a cycle, but it would report `depth`;
    /// a peer needs to distinguish "too deep" from "cyclic" (the text language
    /// treats a cycle as fatal before any value exists).
    /// Annotation-expression edges as a compressed sparse row
    /// (offsets, targets): for node `n`,
    /// `targets[offsets[n]..offsets[n + 1]]` are the constraint-expression
    /// targets of its annotations. Rework 6 finding #3 (MEDIUM):
    /// `check_acyclic`/`check_depth` used content children only, so a
    /// cyclic (or deep) expression annotation passed validation while
    /// encode refused it. Built from the annotations section, which
    /// `check_annotations` has already validated (every constraint
    /// `b < node_count`, every subject in range) before these checks
    /// run. Two linear passes, one allocation per row set -- the
    /// per-node re-scan a naive lookup would need is quadratic on a
    /// module with many annotations.
    fn annotation_expr_csr(&self) -> Result<(Vec<u32>, Vec<u32>)> {
        let count = self.node_count() as usize;
        let ann_count = self.header.span(Section::Annotations).count;
        // Counts are stored UNSHIFTED (offsets[n] = node n's edge
        // count); the prefix-sum loop below turns them into starts, with
        // offsets[count] as the total. Storing them shifted
        // (offsets[n + 1]) with this loop moved every node's targets
        // into the next node's range and dropped the last node's
        // entirely -- a self-loop on the last node vanished, so
        // check_acyclic returned Ok for it (rework 6 fix1d).
        let mut offsets = vec![0u32; count + 1];
        for index in 0..ann_count {
            let (node, kind, _, _) = self.annotation(index)?;
            if kind == crate::layout::ANN_KIND_CONSTRAINT {
                offsets[node as usize] = offsets[node as usize].saturating_add(1);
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
        for index in 0..ann_count {
            let (node, kind, _, b) = self.annotation(index)?;
            if kind == crate::layout::ANN_KIND_CONSTRAINT {
                let slot = &mut cursor[node as usize];
                targets[*slot as usize] = b;
                *slot = slot.saturating_add(1);
            }
        }
        Ok((offsets, targets))
    }

    fn check_acyclic(&self) -> Result<()> {
        let count = self.node_count();
        // Kahn's algorithm: peel nodes with no incoming edge. It is O(V + E)
        // with one child-list derivation per node, where a cursor-based depth
        // first search would re-derive a wide node's children once per edge and
        // turn a 64k-field table into a quadratic validation. Counts saturate:
        // an in-degree above `u32::MAX` needs more edges than `max_edges` allows.
        // Rework 6 finding #3 (MEDIUM): the expression edges join the
        // content edges here and in the peel below -- a cycle through an
        // annotation expression is a cycle in the combined graph.
        let (offsets, targets) = self.annotation_expr_csr()?;
        let mut incoming = vec![0u32; count as usize];
        let mut scratch: Vec<u32> = Vec::new();
        for node in 0..count {
            let rec = self.node(NodeId(node))?;
            self.node_children_into(&rec, &mut scratch)?;
            for child in &scratch {
                let slot = &mut incoming[*child as usize];
                *slot = slot.saturating_add(1);
            }
            for target in
                &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
            {
                let slot = &mut incoming[*target as usize];
                *slot = slot.saturating_add(1);
            }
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
            let rec = self.node(NodeId(node))?;
            self.node_children_into(&rec, &mut scratch)?;
            for child in &scratch {
                let slot = &mut incoming[*child as usize];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(*child);
                }
            }
            for target in
                &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
            {
                let slot = &mut incoming[*target as usize];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(*target);
                }
            }
        }
        if processed != count {
            // Whatever the peel could not reach is on a cycle or depends on one
            // (`incoming` counts edges from nodes that never got peeled). Report
            // the lowest such node so the answer is stable.
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        Ok(())
    }

    fn check_reachability(&self) -> Result<()> {
        self.check_bindings()?;
        // The bindings section's first word is the root id; it must be either the
        // sentinel or an existing node, even when the module holds no nodes.
        let root = self.root()?;
        let count = self.node_count();
        if let Some(root) = root {
            if root.0 >= count {
                return Err(Error::NodeRef(root.0));
            }
        }
        if count == 0 {
            return Ok(());
        }
        let mut roots = Vec::new();
        if let Some(root) = self.root()? {
            roots.push(root.0);
        }
        for (_, id) in self.bindings()? {
            roots.push(id.0);
        }
        for index in 0..self.header.span(Section::Annotations).count {
            let (node, kind, _, b) = self.annotation(index)?;
            roots.push(node);
            if kind == crate::layout::ANN_KIND_CONSTRAINT {
                roots.push(b);
            }
        }
        roots.sort_unstable();
        roots.dedup();
        let mut seen = vec![false; count as usize];
        let mut stack: Vec<u32> = roots;
        let mut scratch: Vec<u32> = Vec::new();
        let mut visited = 0u32;
        while let Some(node) = stack.pop() {
            if seen[node as usize] {
                continue;
            }
            seen[node as usize] = true;
            visited += 1;
            let rec = self.node(NodeId(node))?;
            self.node_children_into(&rec, &mut scratch)?;
            for child in &scratch {
                if !seen[*child as usize] {
                    stack.push(*child);
                }
            }
        }
        if visited != count {
            return Err(Error::Node {
                id: (0..count).find(|id| !seen[*id as usize]).unwrap_or(0),
                reason: "unreachable node",
            });
        }
        Ok(())
    }

    fn check_depth(&self, limits: Limits) -> Result<()> {
        // `Limits::check` has already rejected a zero ceiling, so this function
        // never sees `max_depth == 0`.
        let count = self.node_count();
        if count == 0 {
            return Ok(());
        }
        // A topological sweep, so each edge is examined exactly once. The old
        // cursor walk re-derived a node's children every time its depth grew,
        // which is quadratic on wide nodes and polynomial on diamond graphs.
        // Rework 6 finding #3 (MEDIUM): the expression edges join the
        // content edges -- a node's depth is its depth in the combined
        // graph, so a long expression chain counts against `max_depth`
        // exactly as a long content chain does.
        let (offsets, targets) = self.annotation_expr_csr()?;
        let mut incoming = vec![0u32; count as usize];
        let mut scratch: Vec<u32> = Vec::new();
        for node in 0..count {
            let rec = self.node(NodeId(node))?;
            self.node_children_into(&rec, &mut scratch)?;
            for child in &scratch {
                let slot = &mut incoming[*child as usize];
                *slot = slot.saturating_add(1);
            }
            for target in
                &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
            {
                let slot = &mut incoming[*target as usize];
                *slot = slot.saturating_add(1);
            }
        }
        // Every node with no incoming edge is a root (module root, bindings,
        // annotation subjects). Starting only at node 0 would let a second root
        // carry an arbitrarily deep chain past the ceiling.
        let mut depth = vec![1u32; count as usize];
        let mut queue: std::collections::VecDeque<u32> = incoming
            .iter()
            .enumerate()
            .filter(|(_, degree)| **degree == 0)
            .map(|(node, _)| node as u32)
            .collect();
        if queue.is_empty() {
            // Acyclicity runs first; stay total for a hand-built order and
            // report the same node the cycle check would.
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        let mut processed = 0u32;
        while let Some(node) = queue.pop_front() {
            processed += 1;
            // Saturating: `depth` is bounded by the node count, so this
            // cannot wrap in practice (INF-L13 defence-in-depth); a wrap
            // would have turned a too-deep chain into a shallow one.
            let next = depth[node as usize].saturating_add(1);
            let rec = self.node(NodeId(node))?;
            self.node_children_into(&rec, &mut scratch)?;
            for child in &scratch {
                if next > limits.max_depth {
                    return Err(Error::Depth {
                        limit: limits.max_depth,
                    });
                }
                if next > depth[*child as usize] {
                    depth[*child as usize] = next;
                }
                let slot = &mut incoming[*child as usize];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(*child);
                }
            }
            for target in
                &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
            {
                if next > limits.max_depth {
                    return Err(Error::Depth {
                        limit: limits.max_depth,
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
        if processed != count {
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        Ok(())
    }

    /// Rework 6 finding #1 (CRITICAL) + #3 (MEDIUM), rework 8 finding
    /// #3 (MEDIUM): bound the annotation-edge chain a module may carry,
    /// in the validator.
    ///
    /// The encoder refuses annotation-edge chains deeper than
    /// `MAX_ANNOTATION_SIGNATURE_DEPTH` (128); the validator must refuse
    /// the same shapes, or an image with a 200-edge chain would decode
    /// and then fail to re-encode. A longest-path sweep over the
    /// COMBINED graph -- content edges weight 0, annotation-expression
    /// edges weight +1 -- with the same error the encoder returns, so
    /// both paths agree. A chain of 128 edges is allowed; the 129th
    /// refuses. Runs after `check_acyclic` (the combined graph is
    /// acyclic by then) and before `check_depth`.
    ///
    /// Rework 8 finding #3: the sweep used to relax annotation edges
    /// only, so a chain with a content hop between every expression
    /// edge looked like a set of length-1 paths (max 1) while the
    /// encoder recurses one level per annotation edge -- a hand-crafted
    /// 129-edge interleaved image passed lenient decode and then failed
    /// its canonical re-encode. Content children now inherit their
    /// parent's depth in the same Kahn pass, so the comment "same
    /// boundary as the encoder" is true for interleaved shapes too.
    /// (This does not make the interleaved 128 shape stack-safe on its
    /// own -- that is rework 8 finding #1's iterative conversion.)
    fn check_annotation_depth(&self) -> Result<()> {
        let count = self.node_count();
        if count == 0 {
            return Ok(());
        }
        let (offsets, targets) = self.annotation_expr_csr()?;
        // Rework 8 finding #5 (LOW): with no constraint annotations
        // there is no annotation edge to relax; skip the three
        // node-sized vectors and the sweep entirely.
        if targets.is_empty() {
            return Ok(());
        }
        // The Kahn pass runs over the combined graph, in topological
        // order, so a node's depth is final by the time it is peeled:
        // its content parents and its annotation subjects have all been
        // processed already (a node with annotation in-degree 0 but
        // content in-degree > 0 waits for its content parents, whose
        // depth it inherits).
        let mut incoming = vec![0u32; count as usize];
        let mut scratch: Vec<u32> = Vec::new();
        for node in 0..count {
            let rec = self.node(NodeId(node))?;
            self.node_children_into(&rec, &mut scratch)?;
            for child in &scratch {
                let slot = &mut incoming[*child as usize];
                *slot = slot.saturating_add(1);
            }
            for target in
                &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
            {
                let slot = &mut incoming[*target as usize];
                *slot = slot.saturating_add(1);
            }
        }
        // `depth` counts constraint-expression edges from the chain
        // head, as in the encoder (the tie-break subject is depth 0):
        // the head sits at depth 0, the 128th edge's target sits at
        // depth 128, and the 129th edge's target would sit at 129 and
        // trips the cap. Rework 7: starting at 1 here (as `check_depth`
        // does for its own content-depth ceiling) allowed only 127
        // edges, refusing an image the encoder accepts -- an
        // off-by-one at the boundary. `check_depth` itself is
        // untouched; this is the annotation-depth ceiling only.
        let mut depth = vec![0u32; count as usize];
        let mut queue: std::collections::VecDeque<u32> = incoming
            .iter()
            .enumerate()
            .filter(|(_, degree)| **degree == 0)
            .map(|(node, _)| node as u32)
            .collect();
        if queue.is_empty() {
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        let mut processed = 0u32;
        while let Some(node) = queue.pop_front() {
            processed += 1;
            let next = depth[node as usize].saturating_add(1);
            let rec = self.node(NodeId(node))?;
            self.node_children_into(&rec, &mut scratch)?;
            // Content edges do not grow an annotation chain: the
            // child's weighted depth is the node's.
            for child in &scratch {
                if depth[node as usize] > depth[*child as usize] {
                    depth[*child as usize] = depth[node as usize];
                }
                let slot = &mut incoming[*child as usize];
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    queue.push_back(*child);
                }
            }
            for target in
                &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
            {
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
        if processed != count {
            let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
            return Err(Error::Cycle { node });
        }
        Ok(())
    }
}

/// Check every count against the configured limits and the remaining bytes.
fn validate_counts(header: &Header, limits: Limits) -> Result<()> {
    let checks: [(Section, u32, u32); SECTION_COUNT] = [
        (
            Section::Nodes,
            header.span(Section::Nodes).count,
            limits.max_nodes,
        ),
        (
            Section::Children,
            header.span(Section::Children).count,
            limits.max_children,
        ),
        (
            Section::Fields,
            header.span(Section::Fields).count,
            limits.max_fields,
        ),
        (
            Section::Parts,
            header.span(Section::Parts).count,
            limits.max_parts,
        ),
        (
            Section::Edges,
            header.span(Section::Edges).count,
            limits.max_edges,
        ),
        (
            Section::Strings,
            header.span(Section::Strings).count,
            limits.max_strings,
        ),
        (
            Section::Blobs,
            header.span(Section::Blobs).count,
            limits.max_blobs,
        ),
        (
            Section::Annotations,
            header.span(Section::Annotations).count,
            limits.max_annotations,
        ),
        (
            Section::Units,
            header.span(Section::Units).count,
            limits.max_units,
        ),
        (
            Section::Types,
            header.span(Section::Types).count,
            limits.max_types,
        ),
        (
            Section::Aux,
            header.span(Section::Aux).count,
            limits.max_aux,
        ),
        (
            Section::Numbers,
            header.span(Section::Numbers).count,
            limits.max_numbers,
        ),
        (
            Section::Secrets,
            header.span(Section::Secrets).count,
            limits.max_secrets,
        ),
        (
            Section::Provenance,
            header.span(Section::Provenance).count,
            limits.max_prov_bytes,
        ),
        (
            Section::Hashes,
            header.span(Section::Hashes).count,
            limits.max_hashes,
        ),
        (
            Section::Extensions,
            header.span(Section::Extensions).count,
            limits.max_extensions,
        ),
        (
            Section::Bindings,
            header.span(Section::Bindings).count,
            limits.max_bindings,
        ),
    ];
    for (section, count, limit) in checks {
        if count > limit {
            return Err(Error::Limit {
                kind: section.name(),
                limit: limit as u64,
            });
        }
    }
    Ok(())
}

/// Bound the transient working set of structural validation (INF-06).
///
/// Every large allocation `Validated::new` performs below is summed here
/// from the header counts — before any of it is allocated — and the image is
/// refused with `infinity/limit` (`"working bytes"`) when the sum exceeds
/// `Limits::max_working_bytes`. The phases run sequentially, so the sum
/// overestimates the true peak (it counts every phase as if simultaneous);
/// that is deliberate: the budget is a conservative admission policy, and a
/// caller that needs an extreme-but-valid image raises the ceiling. The
/// terms, each in bytes:
///
/// * `aux` — the aux-used bitmap (one byte per aux entry);
/// * `aux * 8 * 2` — `check_types`: the previous plus the current type's
///   entries, each a `(u32, u32)` pair;
/// * `aux * 4` — `check_nodes`: one constraint/patch node's tag scratch;
/// * `edges * 8` — `check_edges`: the derived set, capped at the stored
///   edge count (the cap is what makes this term exact instead of the
///   total-reference bound);
/// * `max(children, fields, parts, aux) * 4 + 8` — one node's children
///   scratch, reused by every traversal; a node draws from at most one
///   table, so the largest single table bounds it;
/// * `nodes` — `check_reachability`: the seen bitmap;
/// * `nodes * 4` — `check_reachability`: the traversal stack;
/// * `(1 + bindings + 2 * annotations) * 4` — `check_reachability`: the
///   roots (root word, bindings, annotation subjects, constraint exprs);
/// * `bindings * size_of::<(&str, NodeId)>()` — `bindings()`: one `(&str, NodeId)` per binding;
/// * `nodes * 4 * 2` — `check_acyclic`: incoming counts plus the queue;
/// * `nodes * 4 * 3` — `check_depth`: incoming counts, depths, queue;
/// * `nodes * 24 + annotations * 12` — the three annotation-expression
///   CSR arrays (rework 8 finding #5): `check_acyclic` offsets (4n) +
///   targets (4a), `check_depth` offsets (4n) + targets (4a), and
///   `check_annotation_depth` (offsets + targets + incoming + depths +
///   queue: 16n + 4a). The targets count is bounded by the annotation
///   count, so the annotation count is the conservative term;
/// * `(prov_bytes / 16) * size_of::<ProvEntry>()` — `check_provenance`: the entries `Vec`
///   (one entry per 16 provenance bytes, charged at `size_of::<ProvEntry>()` per entry);
/// * `64 KiB` — fixed allowance for the hash state, `Meta`, and the small
///   per-check locals (all O(1)).
///
/// Two allocations are NOT in this sum. The provenance key/value
/// materialisation is bounded separately by the projection guard in
/// `check_provenance`, whose ceiling is this same budget. The canonical
/// proof decodes and re-encodes after the structural checks; its cost is
/// bounded by `Limits::max_decoded_bytes` plus the node arena plus a second
/// image of about the input size (see `Limits::max_working_bytes`).
/// All arithmetic is `u64` saturating: counts are `u32` and every term is a
/// small multiple of a count, so the sum cannot wrap — a hostile header can
/// only make the bound larger, which fails closed.
fn validate_working_bytes(header: &Header, limits: Limits) -> Result<()> {
    // The bound itself lives in `layout::working_bytes_bound` (R2-INF-ENC-02):
    // the encoder checks the same bound before emission, and the two paths
    // must agree exactly. Each phase is added, not maxed: the sum is the
    // conservative bound (see the doc comment above).
    let bound = crate::layout::working_bytes_bound(crate::layout::WorkingBytesCounts {
        nodes: header.span(Section::Nodes).count as u64,
        children: header.span(Section::Children).count as u64,
        fields: header.span(Section::Fields).count as u64,
        parts: header.span(Section::Parts).count as u64,
        edges: header.span(Section::Edges).count as u64,
        aux: header.span(Section::Aux).count as u64,
        bindings: header.span(Section::Bindings).count as u64,
        annotations: header.span(Section::Annotations).count as u64,
        // The provenance section count is a byte length, not an entry count.
        prov_bytes: header.span(Section::Provenance).count as u64,
    });
    if bound > limits.max_working_bytes {
        return Err(Error::Limit {
            kind: "working bytes",
            limit: limits.max_working_bytes,
        });
    }
    Ok(())
}

/// Check section ranges: canonical order, alignment, no overlap, zero padding,
/// and an exact total size.
fn validate_layout(buf: &[u8], header: &Header) -> Result<[u64; SECTION_COUNT]> {
    // Bound the buffer first: every later read is in range only after this.
    if header.total_size > buf.len() as u64 {
        return Err(Error::Truncated {
            needed: header.total_size,
            found: buf.len() as u64,
        });
    }
    if header.total_size < buf.len() as u64 {
        return Err(Error::TrailingBytes {
            at: header.total_size,
        });
    }
    let mut ends = [0u64; SECTION_COUNT];
    let mut cursor = HEADER_SIZE as u64;
    for section in Section::ALL {
        let span = header.span(section);
        if span.offset as u64 != align8(cursor) {
            return Err(Error::Offset {
                section: section.name(),
                offset: span.offset as u64,
            });
        }
        if span.offset as u64 > buf.len() as u64 {
            return Err(Error::Truncated {
                needed: span.offset as u64,
                found: buf.len() as u64,
            });
        }
        // Padding between the previous section and this one must be zero.
        for offset in cursor..span.offset as u64 {
            if buf[offset as usize] != 0 {
                return Err(Error::Padding { offset });
            }
        }
        let end = section_end(buf, header, section, span.offset as u64, span.count)?;
        if end > header.total_size || end > buf.len() as u64 {
            // The declared count cannot be satisfied by the image: a count
            // fault, distinct from an offset/alignment fault.
            return Err(Error::Count {
                field: section.name(),
                value: span.count as u64,
            });
        }
        ends[section as usize] = end;
        cursor = end;
    }
    if header.total_size != align8(cursor) {
        return Err(Error::Offset {
            section: "total-size",
            offset: header.total_size,
        });
    }
    // The alignment slack after the last section belongs to the image and must be
    // zero, exactly like the gaps between sections. All current section ends are
    // 8-aligned, so this loop is empty today; it is the guard that keeps a future
    // variable-length trailing section from opening an unaccounted gap.
    for offset in cursor..align8(cursor) {
        if buf[offset as usize] != 0 {
            return Err(Error::Padding { offset });
        }
    }
    if header.total_size != buf.len() as u64 {
        if header.total_size < buf.len() as u64 {
            return Err(Error::TrailingBytes {
                at: header.total_size,
            });
        }
        return Err(Error::Truncated {
            needed: header.total_size,
            found: buf.len() as u64,
        });
    }
    Ok(ends)
}

fn section_end(
    buf: &[u8],
    _header: &Header,
    section: Section,
    offset: u64,
    count: u32,
) -> Result<u64> {
    // Every index is computed in `u64` with checked arithmetic and bounds-checked
    // against the buffer before it is narrowed to `usize`: a 32-bit target cannot
    // represent `count as usize * stride` for a full-range count, and wrapping
    // there would make the same image validate differently per platform.
    let available = buf.len() as u64;
    let table_len = |stride: u64| -> Result<u64> {
        let bytes = (count as u64).checked_mul(stride).ok_or(Error::Count {
            field: section.name(),
            value: count as u64,
        })?;
        let end = offset.checked_add(bytes).ok_or(Error::Count {
            field: section.name(),
            value: count as u64,
        })?;
        if end > available {
            return Err(Error::Count {
                field: section.name(),
                value: count as u64,
            });
        }
        Ok(end)
    };
    let word = |index: u64, stride: u64, field: u64| -> Result<u32> {
        let at = offset
            .checked_add(index.checked_mul(stride).ok_or(Error::Count {
                field: section.name(),
                value: count as u64,
            })?)
            .and_then(|base| base.checked_add(field))
            .ok_or(Error::Count {
                field: section.name(),
                value: count as u64,
            })?;
        let at = usize::try_from(at).map_err(|_| Error::Count {
            field: section.name(),
            value: count as u64,
        })?;
        read_u32(buf, at)
    };

    let end = match section {
        Section::Strings => {
            if count == 0 {
                offset
            } else {
                // The table holds `count` entries plus one heap-length word.
                let table_end = table_len(4)?.checked_add(4).ok_or(Error::Count {
                    field: "strings",
                    value: count as u64,
                })?;
                if table_end > available {
                    return Err(Error::Count {
                        field: "strings",
                        value: count as u64,
                    });
                }
                let heap_len = word(count as u64, 4, 0)? as u64;
                offset + (count as u64 + 1) * 4 + heap_len
            }
        }
        Section::Blobs => {
            table_len(BLOB_ENTRY_SIZE as u64)?;
            let mut heap = 0u64;
            for index in 0..count as u64 {
                let len = word(index, BLOB_ENTRY_SIZE as u64, 36)? as u64;
                heap = heap.checked_add(len).ok_or(Error::Blob {
                    id: index as u32,
                    reason: "payload heap overflows",
                })?;
            }
            offset + count as u64 * BLOB_ENTRY_SIZE as u64 + heap
        }
        Section::Provenance => offset + count as u64,
        Section::Secrets => {
            table_len(8)?;
            let mut heap = 0u64;
            for index in 0..count as u64 {
                let len = word(index, 8, 4)? as u64;
                heap = heap
                    .checked_add(len)
                    .ok_or(Error::SecretEntry(index as u32))?;
            }
            offset + count as u64 * 8 + heap
        }
        Section::Extensions => {
            if count == 0 {
                offset
            } else {
                table_len(EXT_DIR_SIZE as u64)?;
                let mut max_end = offset + count as u64 * EXT_DIR_SIZE as u64;
                for index in 0..count as u64 {
                    let payload_offset = word(index, EXT_DIR_SIZE as u64, 8)? as u64;
                    let payload_len = word(index, EXT_DIR_SIZE as u64, 12)? as u64;
                    let payload_end =
                        payload_offset
                            .checked_add(payload_len)
                            .ok_or(Error::Extension {
                                tag: 0,
                                reason: "payload range overflows",
                            })?;
                    max_end = max_end.max(payload_end);
                }
                max_end
            }
        }
        Section::Nodes => offset + count as u64 * NODE_RECORD_SIZE as u64,
        Section::Children => offset + count as u64 * 4,
        Section::Fields => offset + count as u64 * FIELD_SIZE as u64,
        Section::Parts => offset + count as u64 * 8,
        Section::Edges => offset + count as u64 * 8,
        Section::Annotations => offset + count as u64 * 16,
        Section::Units => offset + count as u64 * 8,
        Section::Types => offset + count as u64 * 16,
        Section::Aux => offset + count as u64 * 8,
        Section::Numbers => offset + count as u64 * 8,
        Section::Hashes => offset + count as u64 * 32,
        Section::Bindings => offset + count as u64 * 8,
    };
    Ok(end)
}

/// Validate a buffer with the default options.
///
/// This proves structural validity, the stored hash, and the canonical form
/// (INF-02): the image must be exactly the canonical encoding of its own
/// content, proved by decoding and re-encoding inside validation. A
/// structurally valid image carrying slack (a sorted but unreferenced string,
/// blob or type entry the decoder would drop) or a false `canonical` flag is
/// refused with `infinity/not-canonical`, so content addressing, dedup,
/// caching and signatures keyed on the hash are stable across a
/// decode/encode round trip. Use `validate_with` with
/// `DecodeOpts { verify_canonical: false, .. }` for the lenient
/// structural-only check on trusted or migration input.
pub fn validate(buf: &[u8]) -> Result<Meta> {
    Validated::new(buf, crate::layout::DecodeOpts::default()).map(|validated| validated.meta())
}

/// Validate a buffer with explicit options.
pub fn validate_with(buf: &[u8], opts: crate::layout::DecodeOpts) -> Result<Meta> {
    Validated::new(buf, opts).map(|validated| validated.meta())
}

/// Validate and additionally prove `buf` is exactly the canonical encoding of
/// its own content.
///
/// This is the unconditional form of `DecodeOpts { verify_canonical: true }`:
/// an image that is canonical in structure but lacks the `canonical` flag fails
/// with `infinity/not-canonical`, because the canonical encoding of its content
/// carries the flag. The check re-encodes once, inside validation.
pub fn validate_canonical(buf: &[u8], limits: Limits) -> Result<Meta> {
    let opts = crate::layout::DecodeOpts {
        limits,
        verify_hash: true,
        verify_canonical: true,
    };
    Validated::new(buf, opts).map(|validated| validated.meta())
}

/// Parse a provenance block from bytes already validated (used by tests).
pub fn provenance_hash_of(prov: Option<&Provenance>) -> Option<[u8; 32]> {
    prov.and_then(|prov| prov.parent)
}

/// Report whether a value is a hash provenance entry (helper for projections).
pub fn is_hash_entry(entry: &crate::ir::ProvEntry) -> bool {
    matches!(entry.value, ProvValue::Hash(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::encode;
    use crate::ir::{InfinityModule, Inode};
    use crate::layout::DecodeOpts;

    /// `binding_entry` at the last index reads back the last binding, and
    /// at `u32::MAX` reports an offset fault, never a node fault and never
    /// a panic (CAND-R2-INF-DEC-03-R3-F3-R1-L2).
    #[test]
    fn binding_entry_last_and_u32_max() {
        // Bindings are a module-level list, not table fields: build the
        // module with `from_parts`, mirroring `bindings_flood_image` in
        // tests/decode_budget_tests.rs (one Null node; both bindings name it).
        let module = InfinityModule::from_parts(
            vec![Inode::Null],
            Some(NodeId(0)),
            vec![
                ("gateway".to_string(), NodeId(0)),
                ("port".to_string(), NodeId(0)),
            ],
            Vec::new(),
            None,
        );
        let bytes = encode(&module).expect("encode");
        let validated = Validated::new(&bytes, DecodeOpts::default()).expect("valid");
        let count = validated.binding_count().expect("binding count");
        assert_eq!(count, 2, "two bindings");
        // The last entry reads back, cross-checked against `bindings()`:
        // the name id resolves to "port" and the node id matches.
        let (name_id, node) = validated.binding_entry(count - 1).expect("last entry");
        assert_eq!(validated.string(name_id).expect("name string"), "port");
        assert_eq!(
            node,
            validated
                .bindings()
                .expect("bindings")
                .last()
                .expect("last binding")
                .1
        );
        // `u32::MAX` is out of range on any image: the fault is an offset
        // fault naming the bindings section, not a node fault.
        let error = validated
            .binding_entry(u32::MAX)
            .expect_err("u32::MAX is out of range");
        assert_eq!(error.code(), "infinity/offset", "{error}");
        assert!(matches!(
            error,
            Error::Offset {
                section: "bindings",
                ..
            }
        ));
        assert!(
            format!("{error}").contains("bindings"),
            "the fault names the bindings section: {error}"
        );
        assert!(
            format!("{error}").contains("at 4294967295"),
            "the fault carries the out-of-range index: {error}"
        );
    }
}
