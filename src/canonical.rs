//! Canonicalization: the deterministic normal form of a module.
//!
//! Two modules that are logically equal must produce identical bytes and an
//! identical content hash, no matter how they were built. Canonicalization
//! therefore does all of the following, in one pass, before a single byte is
//! written:
//!
//! 1. drops nodes unreachable from the module roots (root, bindings,
//!    annotation subjects and their constraint expressions) — an image can
//!    never hide data in an unreferenced node. `prepare` itself still drops
//!    them; the fail-closed rule lives at the `encode` boundary, which
//!    refuses an unreachable node unless `EncodeOpts::drop_unreachable` is
//!    set (stream deltas, merge — INF-04);
//! 2. numbers nodes in pre-order from the roots, visiting table fields in
//!    key order, so arena construction order is irrelevant;
//! 3. sorts table fields, strings, units, types, blobs, hashes, numbers,
//!    annotations, provenance entries, extension blocks and edges;
//! 4. normalizes floats (`-0.0` → `+0.0`, NaN → one quiet NaN);
//! 5. deduplicates strings, units, types, blobs, hashes, numbers and edges.
//!
//! Secret literals are ordered by node order and never deduplicated: two
//! identical secrets still occupy two table entries so that table length
//! cannot by itself become an equality oracle. Node *order* is not
//! secret-independent, though: the framed tie-break key orders tied
//! subjects by `blake3(secret)` at the secret's position (R2-INF-CANON-01),
//! so the permutation of tied subjects can reveal their digest order --
//! never the bytes, and never more than the content hash (which already
//! commits to the secret bytes) reveals to a verifier.

// Module-level: item docs for this layer live in docs/spec/layout.md and
// docs/spec/streaming.md; the crate root keeps deny(missing_docs) for the
// hand-written public surface.
#![allow(missing_docs)]

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::error::{Error, Result};
use crate::ir::{
    Annotation, AnnotationKind, Constraint, InfinityModule, Inode, InterpPart, NodeId, PatchOp,
    ProvEntry, ProvValue, Provenance, SchemaFieldSpec, TypeSpec,
};
use crate::layout::{canonical_f64, Limits, PROV_ENTRY_SIZE, PROV_HEADER_SIZE};
use crate::unit::UnitTag;

/// Deduplication key for a type table entry: code plus its aux payload.
pub(crate) type TypeKey = (u32, Vec<(u32, u32)>);

/// Deduplication key for a blob entry: identity plus payload presence.
///
/// The key is `(hash, size, has_payload)` — the payload bytes themselves
/// are never part of the key (INF-11) — where `size` is the declared size
/// for a payload-less entry (the 206545b rule, restored by R2-INF-ENC-01
/// rework 2, option A). The table record is only (hash, heap offset,
/// payload length), so two payload-less entries of one hash with no
/// payload entry between them in sort order emit the same
/// `(hash, offset, 0)` record; those adjacent byte-identical records are
/// merged after the sort (see the merge below), which is what keeps the
/// encoder from emitting bytes its own validator refuses: a duplicate
/// record fails `check_blobs`' strict increase, so the merged-away bytes
/// were never valid, and no previously-canonical image changes. The
/// declared size lives on the node records, not in the table, so merging
/// loses no information. The stored `BlobPayload::size` is the entry's
/// declared size (equal to `payload_len` when `has_payload` is true), so
/// the sort by `(hash, size)` emits the pre-fix order -- a payload-less
/// entry sorts by its declared size, not by its emitted length. The
/// `blob_index` below maps each original `BlobKey` to the surviving run
/// entry, and the node-side lookup in `encode.rs` keys a node by
/// `(hash, size, has_payload)` with its own declared size, so each node
/// finds its own entry (or the merged survivor). A materialised payload
/// must Blake3-hash to its entry hash (checked in `prepare`), so two
/// payloads
/// under one key are byte-equal up to a Blake3 collision — exactly the
/// same collision assumption the format already makes for content
/// addressing. The bytes are still compared on a key hit in `prepare`
/// (memcmp, no clone); a mismatch that still hashes to the key is a
/// genuine Blake3 collision, and encode refuses rather than silently
/// addressing two payloads by one key.
pub(crate) type BlobKey = ([u8; 32], u64, bool);

/// A blob payload prepared for the content-addressed heap.
///
/// The payload bytes are NOT stored here (INF-11): they live in the
/// `Prepared::nodes` entry named by `source`, and this struct borrows
/// them by index instead of cloning them. A module with N `Blob` nodes
/// sharing one payload used to pay N full payload clones into this
/// table (plus one more per node for the `blob_index` key and one more
/// per node in `encode.rs`); now the table holds one small record per
/// distinct blob and the bytes are written to the heap straight from
/// the representative node.
#[derive(Debug, Clone, Eq)]
pub(crate) struct BlobPayload {
    pub hash: [u8; 32],
    /// Declared size of the entry: the first-occurrence node's declared
    /// size for this entry's `(hash, size, has_payload)` key (R2-INF-ENC-01
    /// rework 2, option A -- the 206545b rule). A payload-less entry emits
    /// `(hash, offset, 0)`, so its declared size is not table content --
    /// it lives on the nodes -- but the SORT reads this field, so it holds
    /// the declared size, not the emitted length (0): sorting by the
    /// declared size reproduces the pre-fix order -- a detached entry
    /// sorts after a same-hash payload entry with a smaller length,
    /// before one with a larger length, and ties keep the canonical
    /// first-occurrence order (test 4, test 6). The INDEX reads this field
    /// too: `blob_index` keys the entry by `(hash, size, has_payload)`
    /// (see the index build below). Equal to `payload_len` when
    /// `has_payload` is true.
    pub size: u64,
    /// True when a materialised, non-empty payload exists for this entry.
    /// An empty payload and a detached blob both map to `false`: they
    /// encode to the same `(hash, offset, 0)` record, and keying them
    /// apart would emit two duplicate records the validator refuses.
    pub has_payload: bool,
    /// Length of the materialised payload; 0 when `has_payload` is false.
    /// Always equal to `size` when `has_payload` is true (`prepare`
    /// verifies the length); kept as its own field so the heap writer
    /// and the size estimate do not have to re-derive it from the
    /// presence bit.
    pub payload_len: u64,
    /// Index into `Prepared::nodes` of the first node carrying this
    /// entry's payload; `None` when `has_payload` is false. The index
    /// is a prepare-internal representative choice, not canonical
    /// content — it is deliberately excluded from `PartialEq`.
    pub source: Option<usize>,
}

impl BlobPayload {
    /// The payload bytes for this entry, borrowed from the prepared
    /// nodes through `source`. `None` when the entry carries no bytes
    /// — or when the index does not resolve, which cannot happen for
    /// entries `prepare` built (the index comes from the same `nodes`
    /// vec, which is never reordered after the blob pass) but is
    /// reported as "no payload" rather than panicking.
    pub(crate) fn payload_in<'a>(&self, nodes: &'a [Inode]) -> Option<&'a [u8]> {
        let index = self.source?;
        match nodes.get(index)? {
            Inode::Blob { payload, .. } => payload.as_deref(),
            _ => None,
        }
    }
}

impl PartialEq for BlobPayload {
    /// Canonical comparison only: hash, size, presence, length. The
    /// `source` index is excluded — two prepared modules built from
    /// the same logical module in different arena order choose
    /// different representatives for the same payload. Payload *bytes*
    /// are still compared, through `Prepared::nodes` via `node_eq`
    /// (`prepared_eq` in `ir.rs`), and both payloads were verified to
    /// hash to `hash` in `prepare`, so this is as strong as comparing
    /// the bytes here up to the Blake3 assumption the format already
    /// makes.
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash
            && self.size == other.size
            && self.has_payload == other.has_payload
            && self.payload_len == other.payload_len
    }
}

/// One prepared type-table entry with its aux payload (enum members).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PreparedType {
    pub spec: TypeSpec,
    pub aux: Vec<(u32, u32)>,
}

/// Fully canonical, index-resolved module ready for byte emission.
///
/// Deliberately no `Debug`: the struct holds secret bytes and blob payloads, and
/// a derived impl would print them. Deliberately no `Clone` either (INF-08):
/// cloning a prepared module would duplicate every secret it holds, so a
/// caller that needs a second copy prepares again from the module.
#[derive(Default)]
pub(crate) struct Prepared {
    pub nodes: Vec<Inode>,
    pub root: Option<NodeId>,
    pub bindings: Vec<(String, NodeId)>,
    pub annotations: Vec<Annotation>,
    pub provenance: Option<Provenance>,
    pub strings: Vec<String>,
    pub units: Vec<UnitTag>,
    pub types: Vec<PreparedType>,
    pub blobs: Vec<BlobPayload>,
    pub hashes: Vec<[u8; 32]>,
    pub numbers: Vec<i64>,
    pub extensions: Vec<(u64, Vec<u8>)>,
    pub string_index: HashMap<String, u32>,
    pub unit_index: HashMap<UnitTag, u32>,
    pub type_index: HashMap<TypeKey, u32>,
    pub blob_index: HashMap<BlobKey, u32>,
    pub hash_index: HashMap<[u8; 32], u32>,
    pub number_index: HashMap<i64, u32>,
}

impl Prepared {
    /// Secret bytes in node order, borrowed from [`Self::nodes`] (INF-08).
    ///
    /// There is no separate secrets table: the bytes live only in the
    /// `Inode::Secret` values, and the encoder and the size estimate read
    /// them here. An earlier form of this struct kept a second transcription
    /// (`secrets: Vec<Vec<u8>>`, built by `secret.expose().to_vec()` in
    /// `prepare()` and zeroized in `Drop`); it was removed because the nodes
    /// already carry the bytes in exactly the order the secret heap needs
    /// (node order, never deduplicated), so the copy bought nothing and
    /// doubled the live copies during every encode.
    pub(crate) fn secret_bytes(&self) -> impl Iterator<Item = &[u8]> + '_ {
        secret_slices(&self.nodes)
    }

    /// Number of secret nodes, i.e. the secret-heap entry count.
    pub(crate) fn secret_count(&self) -> usize {
        self.secret_bytes().count()
    }
}

/// Borrowed secret bytes of `nodes`, in node order (INF-08).
fn secret_slices(nodes: &[Inode]) -> impl Iterator<Item = &[u8]> + '_ {
    nodes.iter().filter_map(|node| match node {
        Inode::Secret(secret) => Some(secret.expose()),
        _ => None,
    })
}

/// True when `value` is the one NaN bit pattern the format permits.
pub(crate) fn is_canonical_nan(value: f64) -> bool {
    value.to_bits() == crate::layout::CANONICAL_NAN_BITS
}

/// Annotation-expression targets per subject, as a compressed sparse row:
/// `targets[offsets[n]..offsets[n + 1]]` are the constraint expressions of
/// node `n`'s annotations (the validator's `annotation_expr_csr`, over the
/// in-memory annotation list). Shared by `check_annotation_graph` and
/// `check_combined_depth` so the two sweeps cannot disagree about which
/// edges exist. Node references are already range-checked by
/// `validate_structure`, so an out-of-range subject or expression here is
/// unreachable in practice and is reported as `EncodeDangling` rather than
/// panicking.
fn annotation_expr_csr(
    nodes: &[Inode],
    annotations: &[Annotation],
) -> Result<(Vec<u32>, Vec<u32>)> {
    let count = nodes.len();
    let mut offsets = vec![0u32; count + 1];
    for annotation in annotations {
        if let AnnotationKind::Constraint { .. } = &annotation.kind {
            let slot = offsets
                .get_mut(annotation.node.index())
                .ok_or(Error::EncodeDangling(annotation.node.0))?;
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
    for annotation in annotations {
        if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
            let slot = cursor
                .get_mut(annotation.node.index())
                .ok_or(Error::EncodeDangling(annotation.node.0))?;
            if expr.index() >= count {
                return Err(Error::EncodeDangling(expr.0));
            }
            targets[*slot as usize] = expr.0;
            *slot = slot.saturating_add(1);
        }
    }
    Ok((offsets, targets))
}

/// Refuse, at encode, the combined content-plus-annotation depth shapes
/// the wire validator refuses (R2-INF-CANON-01 dialect-bump follow-up 3
/// F1, HIGH): `validate_structure` checks combined depth, but it runs
/// BEFORE secret-locator promotion, so a shape whose depth grows in
/// promotion still encoded to an image the default decoder refused with
/// `infinity/depth`:
///
/// * Shape A -- a module at content depth 4096 whose deepest node carries
///   a `Constraint { expr }` to an off-path node is depth 4097 in the
///   combined graph (the validator's `check_depth` counts content AND
///   annotation-expression edges). Since CAND-R2-INF-DEC02-OPT-C,
///   `validate_structure` refuses this shape pre-promotion too; this
///   sweep still refuses it on the post-promotion graph.
/// * Shape B -- a depth-4096 chain ending in a `SecretRef` to a
///   literal-only `Interpolate` gains a promoted `Secret` child, making
///   the encoded content depth 4097. No limit setting can make such an
///   image canonical, because the canonical proof's re-encode hits the
///   same ceiling again.
///
/// This sweep mirrors the validator's `check_depth` (`validate.rs`) over
/// the in-memory graph: a Kahn longest-path pass over content children
/// plus annotation-expression edges, depth starting at 1 per root, the
/// same `Error::Depth { limit }` when the next depth passes `max_depth`.
/// It runs on the exact nodes and annotations the order is derived from,
/// AFTER promotion and `check_annotation_graph` (which has already proved
/// the combined graph acyclic, so a cycle here is defensive only), and
/// BEFORE the order is derived. It runs even with no constraint
/// annotation: Shape B has none, and the post-promotion content depth is
/// exactly what the pre-promotion `validate_structure` gate cannot see.
/// It does NOT weaken `check_depth` or the 128-edge annotation cap.
fn check_combined_depth(nodes: &[Inode], annotations: &[Annotation], max_depth: u32) -> Result<()> {
    let count = nodes.len();
    if count == 0 {
        return Ok(());
    }
    let (offsets, targets) = annotation_expr_csr(nodes, annotations)?;
    let mut incoming = vec![0u32; count];
    for (index, node) in nodes.iter().enumerate() {
        for child in node.children() {
            if child.index() >= count {
                return Err(Error::EncodeDangling(child.0));
            }
            let slot = &mut incoming[child.index()];
            *slot = slot.saturating_add(1);
        }
        for target in &targets[offsets[index] as usize..offsets[index + 1] as usize] {
            let slot = &mut incoming[*target as usize];
            *slot = slot.saturating_add(1);
        }
    }
    let mut depth = vec![1u32; count];
    let mut queue: std::collections::VecDeque<u32> = incoming
        .iter()
        .enumerate()
        .filter(|(_, degree)| **degree == 0)
        .map(|(node, _)| node as u32)
        .collect();
    if queue.is_empty() {
        // `check_annotation_graph` already proved acyclicity; stay total
        // for a direct caller and report the same node the cycle check
        // would.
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
        for child in nodes[node as usize].children() {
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
        for target in &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
        {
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
        let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
        return Err(Error::Cycle { node });
    }
    Ok(())
}

/// Refuse, at encode, the annotation-graph shapes the wire validator
/// refuses (rework 8 finding #2, HIGH): a cycle in the combined
/// content+annotation-expression graph, or a weighted annotation-edge
/// path longer than `MAX_ANNOTATION_SIGNATURE_DEPTH`.
///
/// `validate_structure` now refuses annotation cycles, counts
/// annotation edges against the caller's depth ceiling
/// (CAND-R2-INF-DEC02-OPT-C), and enforces the absolute 128
/// annotation-edge ceiling too (CAND-R2-INF-DEC02-OPT-C-R1-S8, a
/// third IR sweep mirroring `Validated::check_annotation_depth`).
/// This sweep stays as the encode boundary's own enforcement on the
/// exact graph being encoded: it runs after promotion and dedup,
/// which the pre-promotion `validate_structure` gate cannot see,
/// so an untied >128-edge chain (p17/p19) still cannot encode to an
/// image both decode modes refuse -- and a foreign conforming
/// encoder's such image was unreadable here.
/// The two sweeps below mirror the validator's order and errors
/// (`validate::check_acyclic`, then `check_annotation_depth`): first a
/// Kahn peel over the combined graph for acyclicity, then a weighted
/// longest-path sweep over the same graph (content edges weight 0,
/// annotation-expression edges weight +1 -- the same boundary the
/// validator enforces after the rework 8 finding #3 fix, so encode and
/// decode agree on every shape, tied or untied). A chain of 128
/// annotation edges is allowed; the 129th refuses with
/// `Error::Limit { kind: "annotation depth", limit: 128 }`. With no
/// constraint annotation the function returns `Ok(())` at once
/// (rework 9 finding #4) -- there is no annotation edge to check.
///
/// The sweeps run on the canonicalized nodes and the deduped
/// annotations `prepare` passes to `canonical_order`: secret promotion
/// only appends nodes (existing indices are preserved) and redaction
/// only rewrites text, so the graph checked here is the graph encoded.
/// Node references are already range-checked by `validate_structure`,
/// so an out-of-range child or expression here is unreachable in
/// practice and is reported as `EncodeDangling` rather than panicking.
fn check_annotation_graph(nodes: &[Inode], annotations: &[Annotation]) -> Result<()> {
    // Rework 9 finding #4 (LOW): with no constraint annotation
    // there is no annotation edge in the graph -- the encoder
    // cannot find an annotation cycle or an over-cap annotation
    // path -- so skip the CSR arrays, the two incoming/queue pairs
    // and both sweeps entirely, including for stream/merge
    // re-encodes of dead arenas. Content acyclicity is already
    // proven by `validate_structure`, as in the validator's
    // `check_annotation_depth` early return (validate.rs:2736).
    if !annotations
        .iter()
        .any(|annotation| matches!(&annotation.kind, AnnotationKind::Constraint { .. }))
    {
        return Ok(());
    }
    #[cfg(test)]
    note_annotation_graph_sweep();
    let count = nodes.len();
    if count == 0 {
        return Ok(());
    }
    // The annotation-expression CSR is shared with `check_combined_depth`
    // (one construction, so the two sweeps cannot disagree about the
    // edges).
    let (offsets, targets) = annotation_expr_csr(nodes, annotations)?;
    // Sweep 1: acyclicity over the combined graph. Kahn's algorithm
    // peels nodes with no incoming edge (content children and
    // annotation-expression targets both count); whatever it cannot
    // peel is on a cycle or depends on one.
    let mut incoming = vec![0u32; count];
    for (index, node) in nodes.iter().enumerate() {
        for child in node.children() {
            if child.index() >= count {
                return Err(Error::EncodeDangling(child.0));
            }
            let slot = &mut incoming[child.index()];
            *slot = slot.saturating_add(1);
        }
        for target in &targets[offsets[index] as usize..offsets[index + 1] as usize] {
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
        for child in nodes[node as usize].children() {
            let slot = &mut incoming[child.index()];
            *slot = slot.saturating_sub(1);
            if *slot == 0 {
                queue.push_back(child.0);
            }
        }
        for target in &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
        {
            let slot = &mut incoming[*target as usize];
            *slot = slot.saturating_sub(1);
            if *slot == 0 {
                queue.push_back(*target);
            }
        }
    }
    if processed as usize != count {
        let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
        return Err(Error::Cycle { node });
    }
    // Sweep 2: weighted annotation depth over the same combined graph.
    // The graph is acyclic by sweep 1, so a second Kahn pass in
    // topological order computes the longest weighted path ending at
    // each node: content children inherit their parent's depth (weight
    // 0 -- a content hop does not grow an annotation chain), and an
    // annotation-expression target sits one deeper than its subject
    // (weight +1). Depth starts at 0, as in the encoder's signature
    // frames (the tie-break subject is depth 0); the 129th annotation
    // edge's target would sit at 129 and trips the cap.
    // Rework 9 finding #4 (LOW): sweep 2 reuses sweep 1's `incoming`
    // and `queue` instead of allocating a second pair -- after a full
    // peel every count is back to 0 (sweep 1 returned early otherwise)
    // and the queue is drained, so the counts are rebuilt in place and
    // the queue is refilled. The old code shadowed the first pair with
    // a fresh allocation; a shadowed value drops only at scope end, so
    // both pairs were live through sweep 2.
    for (index, node) in nodes.iter().enumerate() {
        for child in node.children() {
            let slot = &mut incoming[child.index()];
            *slot = slot.saturating_add(1);
        }
        for target in &targets[offsets[index] as usize..offsets[index + 1] as usize] {
            let slot = &mut incoming[*target as usize];
            *slot = slot.saturating_add(1);
        }
    }
    let mut depth = vec![0u32; count];
    for (node, degree) in incoming.iter().enumerate() {
        if *degree == 0 {
            queue.push_back(node as u32);
        }
    }
    if queue.is_empty() {
        // Sweep 1 already proved acyclicity; stay total for a direct
        // caller and report the same node the cycle check would.
        let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
        return Err(Error::Cycle { node });
    }
    processed = 0;
    while let Some(node) = queue.pop_front() {
        processed += 1;
        let next = depth[node as usize].saturating_add(1);
        for child in nodes[node as usize].children() {
            if depth[node as usize] > depth[child.index()] {
                depth[child.index()] = depth[node as usize];
            }
            let slot = &mut incoming[child.index()];
            *slot = slot.saturating_sub(1);
            if *slot == 0 {
                queue.push_back(child.0);
            }
        }
        for target in &targets[offsets[node as usize] as usize..offsets[node as usize + 1] as usize]
        {
            if next > MAX_ANNOTATION_SIGNATURE_DEPTH as u32 {
                return Err(Error::Limit {
                    kind: "annotation depth",
                    limit: MAX_ANNOTATION_SIGNATURE_DEPTH as u64,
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
        let node = incoming.iter().position(|degree| *degree > 0).unwrap_or(0) as u32;
        return Err(Error::Cycle { node });
    }
    Ok(())
}

/// Canonicalize `module` into an index-resolved [`Prepared`] module.
///
/// The ceilings are the decoder's defaults: see [`prepare_with_limits`].
pub(crate) fn prepare(module: &InfinityModule) -> Result<Prepared> {
    prepare_with_limits(module, Limits::default())
}

/// Canonicalize `module` into an index-resolved [`Prepared`] module under
/// the caller's `limits` (R2-INF-ENC-02).
///
/// The default path (`prepare`, and therefore `encode`) uses
/// `Limits::default()`; `encode_with_limits` passes the caller's
/// profile through, so a strict-profile encoding is refused at encode
/// (here, for the prepared ceilings and the decoded budget; in
/// `encode_prepared_into`, for the total size, then the prepared
/// ceilings re-checked under the emission limits, then the
/// emitted-table and working-bytes ceilings) instead of producing an
/// image the strict decoder refuses. The limits bound the input arena first
/// (`validate_structure`), the post-promotion depth
/// (`check_combined_depth`), and -- at the end, on the finished tables
/// -- every prepared count and byte total (`check_prepared_limits`);
/// the table counts that need the built node tables (children, fields,
/// parts, aux, edges) and the working-bytes bound are checked in
/// `encode_prepared_into` (`src/encode.rs`).
pub(crate) fn prepare_with_limits(module: &InfinityModule, limits: Limits) -> Result<Prepared> {
    // A zero anywhere is an argument error, not a limit the encoder
    // discovers later (the same rule `Limits::check` enforces for the
    // decoder -- see `Validated::new`).
    limits.check()?;
    // The ceilings are the caller's (INF-09): a `0` depth used to mean
    // "no ceiling", so encode accepted modules deeper than
    // `limits.max_depth` that the decoder then refused. Encode now
    // refuses them first, with `infinity/depth`. The node ceiling is the
    // same rule (CAND-CANON03-NF-R1-F1): it was `u32::MAX`, so a
    // caller-built module with more than `max_nodes` (4M at the defaults)
    // bought unbounded `prepare` work and an image the decoder refuses.
    // Encode now refuses it first, with `infinity/limit` (kind "nodes").
    // The output size gets the same treatment in `exact_image_size`
    // (kind "total bytes").
    module.validate_structure(limits.max_nodes as u64, limits.max_depth)?;

    // 1. Normalize node contents in place (field order, float bits).
    let canonical_nodes: Vec<Inode> = module.nodes().iter().map(normalize).collect();

    // Secret material that must not survive inside free text metadata. Read it
    // *before* promotion, and take whole secrets only: an interpolated locator
    // contributes fragments (`"hunter-"`), and rewriting every occurrence
    // of such a fragment in prose would destroy the annotation. A fragment
    // that is a substring of `***SECRET***` would refuse the module outright
    // if it reached stored metadata prose (the fragment refusal, step 1b,
    // still applies at any length there). The fragments stay in the
    // export redaction set (`interop::secret_texts`), so no projection or
    // text export publishes them.
    let secret_literals = storage_secret_texts(&canonical_nodes);

    // 1b. Promote secret locators out of the public string heap.
    //
    // `active-core` models `secret("literal")` as a `Secret { locator }` node
    // whose locator is an ordinary string literal. Left alone, that literal
    // would land in the string heap and a naive `strings module.ainf` would
    // read it back. Every literal a secret locator reaches — a plain string, an
    // interpolated part, or either one inside an expression such as
    // `secret(pw + "-suffix")` — is re-encoded as a structural secret (or a
    // `Secret` reference from an interpolation): the bytes move to the secret
    // heap, which no projection enumerates.
    let (mut canonical_nodes, fragments) = promote_secret_locators(canonical_nodes, module)?;
    // A promoted fragment is not a stored-metadata redaction target: rewriting
    // every occurrence of a one-byte fragment would destroy the prose. It must
    // therefore not occur in the metadata at all. If it did, the image would not
    // be a fixed point: a decoded fragment is an ordinary secret on the next
    // pass, so `encode(decode(image))` would differ (or refuse). Fail loud.
    // Three bounds apply (R2-INF-CANON-03; the third is rework 1, H3).
    // First, the refusal covers only fragments the image actually stores
    // -- `prepare` drops fragments from nodes canonical numbering drops.
    // Second, the length floor (`MIN_FRAGMENT_LEN`, 4 bytes) applies only
    // to surfaces that are never redacted (labels and other structural
    // text): a shorter match there is not a copy of secret material.
    // Stored metadata prose (annotations, provenance, deprecation notes)
    // keeps the veto at ANY length -- a fragment there breaks the
    // canonical fixed point on re-encode, when the promoted fragment is
    // a whole secret and the prose is redacted (or the redaction refuses,
    // when the fragment sits inside the marker). The audit's recommended
    // floor for the annotation/provenance checks would admit images
    // `decode` refuses as not canonical: with the floor applied to
    // annotations, an image encodes but its re-encode redacts the prose,
    // so `decode` refuses the re-encoded image as not canonical; the
    // floor's scope is therefore labels and structural text only. Third,
    // the floor is chunk-proof: a structural text holding at least two
    // counted fragment matches from one interpolation refuses even below
    // the floor (see `contains_chunked_fragments`) -- the join
    // reassembles secret material -- and the ordered concatenation of an
    // interpolation's literal parts is itself a fragment (the skeleton,
    // rework 3, F-A), so a text holding the whole literal sequence
    // refuses too. A single below-floor fragment per interpolation is
    // the documented residual (see `contains_fragment`). The chunk rule
    // is also aggregated per interpolation over the collected string
    // heap (rework 2, F3): two heap entries each holding one part
    // refuse, because the image holds the join -- but only for fragments
    // of at least 3 bytes (rework 3, F-B): 2-byte fragments are excluded
    // from the per-image aggregation, or ordinary identifiers would
    // refuse unrelated modules. Fourth, the work itself is budgeted
    // (CAND-CANON03-NF-R1-F1): the veto's scan work is capped by one
    // cumulative budget (`MAX_FRAGMENT_SCAN_BYTES`) and the fragment
    // list by `MAX_FRAGMENT_COUNT`, so the veto cannot cost more than
    // the budget no matter how many labels or fragments the module
    // carries -- the per-text ceiling alone would multiply by the
    // number of labels, exactly the quadratic this caps.
    // The fragment check runs after the metadata redaction below, on the text
    // that is actually stored: inserting the marker can create a fragment at a
    // boundary, and a fragment inside the marker would otherwise slip through.

    // One cumulative redaction budget for the whole metadata block: a
    // per-string ceiling multiplies by the number of annotations and entries.
    let redaction = std::cell::Cell::new(MAX_REDACTION_SCAN_BYTES);

    // A deprecation note is stored prose, exactly like an annotation. Redact it
    // **before** the node order is derived: `content_key` renders the note when a
    // schema field is an annotation subject, so ordering by the unredacted text
    // and storing the redacted one makes the image a different fixed point (two
    // subjects can swap places). It must also run before the string heap is
    // collected, because `Inode::strings` interns the note.
    for node in &mut canonical_nodes {
        if let Inode::SchemaField(spec) = node {
            if let Some(text) = &mut spec.deprecated {
                *text = try_redact_text_with(text, &secret_literals, &redaction)?;
            }
        }
    }

    // 1c. Redact the annotation prose **before** the order is derived: the
    // tie-break reads it to tell two subjects that render identically apart, and
    // ordering by the raw text while storing the redacted one would make the
    // image a different fixed point (the same rule as the deprecation note
    // above).
    // Rework 5 finding #6 (LOW): dedup the raw annotation list BEFORE
    // the redaction loop, with the same key `sorted_annotations`
    // applies. Redaction scans every annotation (cost = secrets x
    // text x 8 per annotation), so N identical duplicates spent N
    // times the budget for a canonical form of one annotation; dedup
    // again after redaction below, since redaction can map distinct
    // texts onto one.
    // R2-INF-ENC-07: sort the raw list, refuse the exact duplicates the
    // dedup below would silently drop, then dedup. The sort + dedup are
    // exactly what `sorted_annotations` does (same key, same predicate,
    // same `dedup_by` semantics); the refusal runs between them because it
    // must see the sorted PRE-dedup list -- after dedup the duplicates are
    // gone and only a length comparison could report them, without the
    // kind. No extra sort and no clone: the common case costs one
    // `windows(2)` scan. The refusal runs BEFORE redaction, so no
    // redaction budget is spent on duplicates (Rework 5 finding #6), and
    // the dedup stays: `canonical_order` must see the deduped set (Rework 4
    // finding #1a tie-break property). Exact duplicates never reach the
    // R2-INF-ENC-06 refusal below: they are refused here, on raw identity,
    // not through redaction.
    let mut deduped_raw_annotations = module.annotations().to_vec();
    sort_annotations(&mut deduped_raw_annotations);
    refuse_duplicate_annotations(&deduped_raw_annotations)?;
    deduped_raw_annotations.dedup_by(|a, b| annotations_are_duplicates(a, b));
    let redacted_annotations: Vec<Annotation> = deduped_raw_annotations
        .iter()
        .map(|annotation| {
            let kind: Result<AnnotationKind> =
                match &annotation.kind {
                    AnnotationKind::Intent(text) => Ok(AnnotationKind::Intent(
                        try_redact_text_with(text, &secret_literals, &redaction)?,
                    )),
                    AnnotationKind::Constraint { source, expr } => Ok(AnnotationKind::Constraint {
                        source: try_redact_text_with(source, &secret_literals, &redaction)?,
                        expr: *expr,
                    }),
                    AnnotationKind::AiImmutable(flag) => Ok(AnnotationKind::AiImmutable(*flag)),
                };
            Ok(Annotation {
                node: annotation.node,
                kind: kind?,
            })
        })
        .collect::<Result<Vec<Annotation>>>()?;
    // Rework 10 finding #7 (LOW): the raw deduped list is dead
    // after this map -- its texts live on only in the redacted
    // list now -- so drop it here instead of holding a whole
    // extra copy of the annotation text through the sweep, the
    // order and the remap below.
    drop(deduped_raw_annotations);

    // Rework 4 finding #1a (HIGH): dedup the annotations BEFORE the
    // order is derived. `canonical_order` reads the list it is given:
    // a duplicate annotation -- which storage dedups away, so the stored
    // set is unchanged -- changed the tie-break signature and selected a
    // different image for the same content. `sorted_annotations` is the
    // same sort+dedup storage applies below, so ordering by the deduped
    // set and storing the deduped set agree; the sort is by pre-remap
    // node id, which is deterministic here.
    // R2-INF-ENC-06: sort the redacted list, refuse the pairs the dedup
    // below would silently drop, then dedup. The sort + dedup are exactly
    // what `sorted_annotations` does (same key, same predicate, same
    // `dedup_by` semantics); the refusal runs between them because it must
    // see the sorted PRE-dedup list -- after dedup the collision is gone
    // and only a length comparison could report it, without the kind. No
    // extra sort and no clone: the common case costs one `windows(2)` scan.
    // Exact duplicates never reach here: the raw list was already deduped
    // above (step 1c, `sorted_annotations` on the raw list), so a pair
    // found here differs in the raw texts and collides only through
    // redaction -- the ENC-06 precondition.
    let mut deduped_annotations = redacted_annotations;
    sort_annotations(&mut deduped_annotations);
    refuse_redacted_annotation_collisions(&deduped_annotations)?;
    deduped_annotations.dedup_by(|a, b| annotations_are_duplicates(a, b));
    // Rework 8 finding #2 (HIGH): refuse at encode what the decoder
    // refuses. `validate_structure` above now refuses annotation cycles,
    // counts annotation edges against the default depth ceiling
    // (CAND-R2-INF-DEC02-OPT-C), and enforces the absolute 128
    // annotation-edge ceiling too (CAND-R2-INF-DEC02-OPT-C-R1-S8).
    // This sweep still runs on the exact nodes and annotations the
    // order is derived from, before the order is derived, and returns
    // the same errors the wire validator returns (`Error::Cycle`,
    // `Error::Limit { kind: "annotation depth" }`) -- it is the encode
    // boundary's own enforcement after promotion and dedup, which the
    // pre-promotion gate cannot see.
    check_annotation_graph(&canonical_nodes, &deduped_annotations)?;
    // Follow-up 3 F1 (HIGH): refuse at encode the combined-depth shapes
    // the decoder refuses. `validate_structure` above checks combined
    // depth, but it ran before promotion, so a 4096-deep module with a
    // constraint edge to an off-path node (Shape A) and a 4096-deep
    // chain whose deepest node gains a promoted `Secret` child (Shape B)
    // both encoded to images the default decoder refused with
    // `infinity/depth`. This sweep runs on the exact nodes and
    // annotations the order is derived from, after promotion and the
    // annotation-graph check, and returns `Error::Depth` before the order
    // is derived.
    check_combined_depth(&canonical_nodes, &deduped_annotations, limits.max_depth)?;
    // 2. Pre-order numbering from the roots.
    let order = canonical_order(&canonical_nodes, module, &deduped_annotations)?;
    // R2-INF-CANON-03 (a): `promote_secret_locators` collects fragments
    // from every `SecretRef` in the arena, including ones canonical
    // numbering drops (a stream delta or merge leaves a replaced subtree
    // unreachable, and the encode drops it). The fixed-point rationale
    // for the refusal covers only text the image actually stores, so
    // keep only the fragments whose source interpolation survives in the
    // canonical node set -- the `order` above is exactly that set. A
    // fragment from a dropped node can no longer veto the encode; a
    // fragment the image does store still vetoes below.
    let mut in_canonical = vec![false; canonical_nodes.len()];
    for id in &order {
        in_canonical[id.index()] = true;
    }
    // The source tag is kept, not stripped to bare text: the chunk-proof
    // rule (R2-INF-CANON-03 rework 1, H3) needs to know which fragments
    // came from one interpolation.
    let fragments: Vec<(NodeId, String)> = fragments
        .into_iter()
        .filter(|(source, _)| in_canonical.get(source.index()).copied().unwrap_or(false))
        .collect();
    let mut remap = vec![NodeId::NONE; canonical_nodes.len()];
    for (new_index, old) in order.iter().enumerate() {
        remap[old.index()] = NodeId(new_index as u32);
    }

    // 3. Rebuild nodes in canonical order with remapped references.
    //
    // The canonical nodes are consumed rather than cloned: an owned slot vector
    // lets each node move into its final position and have its references
    // rewritten in place. For a 10k-field table this removes one full clone of
    // every field name (see `docs/spec/performance.md`, batch encode).
    let mut slots: Vec<Option<Inode>> = canonical_nodes.into_iter().map(Some).collect();
    let mut nodes: Vec<Inode> = Vec::with_capacity(slots.len());
    for old in &order {
        let mut node = slots[old.index()]
            .take()
            .ok_or(Error::EncodeDangling(old.0))?;
        remap_node_in_place(&mut node, &remap)?;
        nodes.push(node);
    }

    let root = module.root().map(|id| remap[id.index()]);
    let mut bindings: Vec<(String, NodeId)> = module
        .bindings()
        .iter()
        .map(|(name, id)| (name.clone(), remap[id.index()]))
        .collect();
    bindings.sort_by(|a, b| a.0.cmp(&b.0));

    // One cumulative redaction budget for the whole metadata block: a
    // per-string ceiling multiplies by the number of annotations and entries.
    // Rework 10 finding #7 (LOW): the remap below used to clone
    // every annotation text a third time (after `to_vec` and the
    // redaction map). When no secret applies the redaction was the
    // identity, so the texts here are the originals -- move them
    // into the remapped list instead of cloning them. With secrets
    // present the clone is kept: the redaction map already paid for
    // fresh strings, and the review's minimal fix scopes the move
    // to the no-secrets path. `deduped_annotations` is dead after
    // this remap either way, so the move is always sound.
    let remap_annotation = |annotation: Annotation| {
        let node = remap[annotation.node.index()];
        let kind = match annotation.kind {
            AnnotationKind::Intent(text) => AnnotationKind::Intent(text),
            AnnotationKind::Constraint { source, expr } => AnnotationKind::Constraint {
                source,
                expr: remap[expr.index()],
            },
            AnnotationKind::AiImmutable(flag) => AnnotationKind::AiImmutable(flag),
        };
        Annotation { node, kind }
    };
    let annotations: Vec<Annotation> = if secret_literals.is_empty() {
        deduped_annotations
            .into_iter()
            .map(|annotation| {
                // Rework 12 finding F5 (LOW): the moved counter makes
                // the no-secrets half of the remap gate fail-able.
                #[cfg(test)]
                note_remap_annotation_moved();
                remap_annotation(annotation)
            })
            .collect()
    } else {
        deduped_annotations
            .iter()
            .map(|annotation| {
                #[cfg(test)]
                note_remap_annotation_cloned_bytes(remap_annotation_text_bytes(annotation));
                remap_annotation(annotation.clone())
            })
            .collect()
    };

    // 4. Collect and sort every symbol table.
    let mut strings = Vec::new();
    for node in &nodes {
        node.strings(&mut strings);
    }
    // Named (custom) units carry their name in the string heap.
    for node in &nodes {
        if let Inode::Quantity {
            unit: UnitTag::Named(name),
            ..
        } = node
        {
            strings.push(name.clone());
        }
    }
    for (name, _) in &bindings {
        strings.push(name.clone());
    }
    for annotation in &annotations {
        match &annotation.kind {
            AnnotationKind::Intent(text) => strings.push(text.clone()),
            AnnotationKind::Constraint { source, .. } => strings.push(source.clone()),
            AnnotationKind::AiImmutable(_) => {}
        }
    }
    let provenance = module
        .provenance()
        .cloned()
        .map(|prov| redact_provenance(prov, &secret_literals, &redaction))
        .transpose()?;
    // One cumulative fragment-scan budget for the whole veto (see
    // `MAX_FRAGMENT_SCAN_BYTES`): a per-text ceiling would multiply by
    // the number of labels, exactly the quadratic this caps.
    let fragment_scan = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
    if !fragments.is_empty() {
        reject_fragments_in_annotations(&annotations, &fragments, &fragment_scan)?;
        reject_fragments_in_provenance(provenance.as_ref(), &fragments, &fragment_scan)?;
        reject_fragments_in_labels(&nodes, &bindings, &annotations, &fragments, &fragment_scan)?;
    }
    if let Some(prov) = &provenance {
        if let Some(producer) = &prov.producer {
            strings.push(producer.clone());
        }
        if let Some(model) = &prov.model {
            strings.push(model.clone());
        }
        if let Some(tool) = &prov.tool {
            strings.push(tool.clone());
        }
        for entry in &prov.entries {
            strings.push(entry.key.clone());
            if let ProvValue::Text(text) = &entry.value {
                strings.push(text.clone());
            }
        }
    }
    strings.sort();
    strings.dedup();
    // R2-INF-CANON-03 rework 2, F3: the per-text chunk rule is bypassed
    // by splitting the join across two heap entries, so aggregate per
    // interpolation over the collected heap -- the exact strings the
    // image stores. Runs here, after the heap is complete (including
    // provenance), and only when fragments exist.
    if !fragments.is_empty() {
        reject_chunked_fragments_across_heap(&strings, &fragments, &fragment_scan)?;
    }
    // R2-INF-CANON-02: a whole secret used as a structural label would land
    // verbatim in the public string heap. The heap is collected above from
    // every surface `Inode::strings` interns (field names, binding names,
    // Env names, unit names, media types, patch paths, constraint and enum
    // strings) plus annotation prose and provenance -- prose is already
    // redacted, so a surviving whole-secret entry can only be a label (or
    // a plain `Str` value, which `Inode::strings` interns too). Refuse the
    // encode: a label is a structural identifier, so redacting it would
    // change the module's meaning. Checked here, on the exact set of
    // strings that will land in the heap.
    //
    // Rework 2 F3: the secret set is the secrets the image actually
    // stores -- the `Inode::Secret` nodes in the post-order `nodes` --
    // not `storage_secret_texts` over the whole pre-promotion arena. The
    // old set was a superset in two ways: a secret orphaned by a stream
    // delta or merge (dropped from `nodes` by `drop_unreachable`) still
    // vetoed the encode although the produced image contains no secret,
    // and a `SecretRef` locator literal the module root also reaches --
    // deliberately NOT promoted, so it stays public -- vetoed a module
    // that encoded pre-commit. Promotion has already moved every other
    // locator literal into a `Secret` node, so the stored set still
    // catches every genuine case: promoted locator literals, plain `Str`
    // copies, and labels equal to a `Secret`.
    // R2-INF-CANON-02 rework 3 F7: the set is borrowed `&str` slices, not
    // lossy `String` copies -- a non-UTF-8 secret can never equal a
    // `String` label, so `from_utf8(...).ok()` drops it instead of
    // rendering it as U+FFFD and vetoing a legal label. No secret bytes
    // are copied (INF-08); `secret_literals` above already holds the one
    // copy the metadata redaction needs.
    let stored_secrets: HashSet<&str> = nodes
        .iter()
        .filter_map(|node| match node {
            Inode::Secret(secret) => std::str::from_utf8(secret.expose()).ok(),
            _ => None,
        })
        .filter(|secret| !secret.is_empty())
        .collect();
    reject_secrets_in_labels(&strings, &stored_secrets)?;
    let string_index: HashMap<String, u32> = strings
        .iter()
        .enumerate()
        .map(|(index, value)| (value.clone(), index as u32))
        .collect();

    let mut units: Vec<UnitTag> = Vec::new();
    for node in &nodes {
        if let Inode::Quantity { unit, .. } = node {
            units.push(unit.clone());
        }
    }
    units.sort_by(|a, b| (a.discriminant(), a.name()).cmp(&(b.discriminant(), b.name())));
    units.dedup();
    let unit_index: HashMap<UnitTag, u32> = units
        .iter()
        .enumerate()
        .map(|(index, unit)| (unit.clone(), index as u32))
        .collect();

    // Types are deduplicated by (discriminant, enum members) and sorted.
    let mut type_payloads: Vec<(u32, Vec<(u32, u32)>)> = Vec::new();
    for node in &nodes {
        if let Inode::SchemaField(spec) = node {
            type_payloads.push(type_payload(spec, &string_index)?);
        }
    }
    type_payloads.sort();
    type_payloads.dedup();
    let mut types = Vec::with_capacity(type_payloads.len());
    let mut type_index = HashMap::new();
    for (index, (code, aux)) in type_payloads.iter().enumerate() {
        // The prepared payload came from this module, so a miss here is an
        // encoder fault (a dangling reference), not a reader's string-ref fault.
        let spec = type_from_prepared(*code, aux, &strings)
            .map_err(|_| Error::Encode("schema type references an uninterned string"))?;
        types.push(PreparedType {
            spec,
            aux: aux.clone(),
        });
        type_index.insert((*code, aux.clone()), index as u32);
    }

    // Blobs: deduplicate by (hash, size, payload presence) -- the size
    // is the declared size for a payload-less entry (R2-INF-ENC-01
    // rework 2, option A: the 206545b rule). The table record is only
    // (hash, heap offset, payload length), so two payload-less entries
    // of one hash with no payload entry between them in sort order emit
    // two identical (hash, offset, 0) records, which `check_blobs`
    // refuses as "not sorted" (the original ENC-01 bug); the merge below
    // folds adjacent byte-identical emitted records into one, so the
    // encoder never emits those bytes -- and the merged-away bytes were
    // never valid, so no previously-canonical image changes. The
    // declared size lives on the node records, not in the table, so
    // merging loses no information. The stored `size` is the entry's
    // declared size, so the sort by (hash, size) emits the pre-fix
    // order: a payload-less entry sorts by its declared size against a
    // same-hash payload entry's length, and ties keep the canonical
    // first-occurrence order (the sort is stable). The `blob_index`
    // below maps each original (hash, size, has_payload) key to the
    // surviving run entry, matching the node-side lookup in `encode.rs`.
    //
    // The payload bytes are never cloned here (INF-11). Each distinct
    // payload is verified once — the first occurrence runs the Blake3
    // check, later occurrences are memcmp'd against the representative's
    // bytes (no clone, no second hash) — and the table holds one small
    // record per distinct blob, borrowing its bytes from the first node
    // that carries them (`BlobPayload::source`, an index into `nodes`).
    // `blob_seen` is the dedup: `blobs` is already duplicate-free when
    // the loop ends, so there is no `dedup()` pass; the stable sort by
    // (hash, size) then orders first occurrences exactly as the old
    // sort-plus-dedup ordered the survivors. `nodes` is not reordered
    // after this point, so the `source` indices stay valid in `Prepared`.
    let mut blobs: Vec<BlobPayload> = Vec::new();
    let mut blob_seen: HashMap<BlobKey, usize> = HashMap::new();
    for (node_index, node) in nodes.iter().enumerate() {
        if let Inode::Blob {
            hash,
            size,
            tainted,
            payload,
            ..
        } = node
        {
            if *tainted && payload.is_some() {
                return Err(Error::Encode("a tainted blob must not carry a payload"));
            }
            // An empty payload and a detached blob encode to the same
            // (hash, offset, 0) record; keying them apart would emit two
            // duplicate records the validator refuses.
            let has_payload = !*tainted && payload.as_ref().is_some_and(|bytes| !bytes.is_empty());
            if let Some(bytes) = payload {
                // The image is validated on the way in, so an inconsistent blob
                // has to fail here: emitting it would produce bytes the crate
                // refuses to read back.
                if bytes.len() as u64 != *size {
                    return Err(Error::Encode("blob payload length disagrees with size"));
                }
                if !has_payload {
                    // Empty payload: hashing zero bytes is O(1), and the
                    // validator holds a flagged empty node to blake3("")
                    // (its node arm checks `size == 0` against the empty
                    // hash), so every empty node is verified individually,
                    // exactly as before. A detached node carries no bytes
                    // and needs no check: it may declare any hash.
                    if blake3::hash(bytes).as_bytes() != hash {
                        return Err(Error::Encode("blob payload hash mismatch"));
                    }
                }
            }
            // R2-INF-ENC-01 rework 2, option A: the size is part of
            // the key for a payload-less entry too -- its declared size
            // (the 206545b rule). A payload-less entry emits
            // (hash, offset, 0), so entries of one hash with distinct
            // declared sizes survive as distinct entries; the merge
            // below folds the ones that would emit byte-identical
            // records.
            let key: BlobKey = (*hash, *size, has_payload);
            if let Some(&representative) = blob_seen.get(&key) {
                if has_payload {
                    // A later node for the same key: the payloads must be
                    // byte-equal (both hash to `hash`, verified below on
                    // mismatch). Compare, don't clone and don't re-hash.
                    let representative_bytes = match &nodes[representative] {
                        Inode::Blob {
                            payload: Some(bytes),
                            ..
                        } => bytes,
                        _ => {
                            return Err(Error::Encode(
                                "blob representative missing from prepared module",
                            ));
                        }
                    };
                    let bytes = payload
                        .as_ref()
                        .expect("has_payload implies a payload is present");
                    if bytes.as_slice() != representative_bytes.as_slice() {
                        // The bytes differ, so at most one of them hashes
                        // to `hash`. Re-hash this one: a mismatch is the
                        // same refusal as before; a match means two
                        // distinct payloads share a Blake3 hash and size,
                        // and one key cannot address both — refuse
                        // (fail closed) instead of silently aliasing
                        // them.
                        if blake3::hash(bytes).as_bytes() != hash {
                            return Err(Error::Encode("blob payload hash mismatch"));
                        }
                        return Err(Error::Encode(
                            "blob payload hash collision: two distinct payloads share a hash and size",
                        ));
                    }
                }
                continue;
            }
            if has_payload {
                // First occurrence of this key: verify the payload
                // hashes to its entry hash (the one Blake3 per distinct
                // payload; later nodes with the same key are memcmp'd
                // against this representative instead).
                let bytes = payload
                    .as_ref()
                    .expect("has_payload implies a payload is present");
                if blake3::hash(bytes).as_bytes() != hash {
                    return Err(Error::Encode("blob payload hash mismatch"));
                }
            }
            blob_seen.insert(key, node_index);
            blobs.push(BlobPayload {
                hash: *hash,
                // R2-INF-ENC-01 rework 2, option A: the entry's declared
                // size -- the first occurrence's declared size for this
                // (hash, size, has_payload) key (equal to the payload
                // length when `has_payload` is true, which `prepare`
                // verifies above). The sort below reads this field, so
                // it must be the declared size, not the emitted length
                // (0): sorting by the declared size reproduces the
                // pre-fix order. The index below reads this field too
                // (it keys the entry by (hash, size, has_payload)).
                size: *size,
                has_payload,
                payload_len: if has_payload {
                    payload
                        .as_ref()
                        .expect("has_payload implies a payload is present")
                        .len() as u64
                } else {
                    0
                },
                source: if has_payload { Some(node_index) } else { None },
            });
        }
    }
    // R2-INF-ENC-01 rework 2, option A: the sort key is (hash, size),
    // where `size` is the declared size for a payload-less entry and
    // the payload length otherwise -- so this reproduces the pre-fix
    // order: within one hash a payload-less entry sorts by its declared
    // size against the payload length, and equal sizes keep the
    // canonical first-occurrence order (the sort is stable). The emitted
    // (hash, offset, length) tuples are strictly increasing for the
    // survivors -- a payload entry emitted first leaves a later
    // payload-less entry at a later heap offset -- so emission and
    // validation order agree.
    blobs.sort_by_key(|blob| (blob.hash, blob.size));
    // Merge adjacent emitted records that are byte-identical (same hash,
    // same offset, length 0): two payload-less entries of one hash with
    // no payload entry between them in sort order both emit
    // (hash, offset, 0), and a duplicate record fails `check_blobs`'
    // strict increase -- the original ENC-01 bug. Only adjacent records
    // can be identical (the sort groups one hash, and the heap offset
    // only advances at a payload entry, which never merges: its length
    // is nonzero), and the merged-away bytes were never valid, so the
    // merge changes no previously-canonical image. The survivor is the
    // first record of the run in emission order (the smallest declared
    // size in the run -- the sort already ordered it first).
    // `blob_index` maps EACH original key to its surviving run entry, so
    // every node finds its own entry (or the merged survivor) through
    // the node-side lookup in `encode.rs`, which keys a node by
    // (hash, size, has_payload) with its own declared size.
    let mut heap_offset: u64 = 0;
    let mut survivor_offset: u64 = 0;
    let mut survivors: Vec<BlobPayload> = Vec::with_capacity(blobs.len());
    let mut blob_index: HashMap<BlobKey, u32> = HashMap::with_capacity(blobs.len());
    for blob in blobs {
        let key: BlobKey = (blob.hash, blob.size, blob.has_payload);
        let payload_len = blob.payload_len;
        let merges_into_survivor = match survivors.last() {
            Some(last) => {
                last.hash == blob.hash
                    && survivor_offset == heap_offset
                    && last.payload_len == 0
                    && payload_len == 0
            }
            None => false,
        };
        if merges_into_survivor {
            blob_index.insert(key, (survivors.len() - 1) as u32);
        } else {
            survivor_offset = heap_offset;
            blob_index.insert(key, survivors.len() as u32);
            survivors.push(blob);
        }
        heap_offset = heap_offset
            .checked_add(payload_len)
            .ok_or(Error::TooLarge)?;
    }
    let blobs = survivors;

    // Hashes: provenance hash values.
    let mut hashes: Vec<[u8; 32]> = Vec::new();
    if let Some(prov) = &provenance {
        if let Some(parent) = prov.parent {
            hashes.push(parent);
        }
        for entry in &prov.entries {
            if let ProvValue::Hash(hash) = &entry.value {
                hashes.push(*hash);
            }
        }
    }
    hashes.sort();
    hashes.dedup();
    let hash_index: HashMap<[u8; 32], u32> = hashes
        .iter()
        .enumerate()
        .map(|(index, hash)| (*hash, index as u32))
        .collect();

    // Numbers: constraint bounds and integer provenance values.
    let mut numbers: Vec<i64> = Vec::new();
    for node in &nodes {
        if let Inode::Constrained {
            constraint: Constraint::MinMax { min, max },
            ..
        } = node
        {
            numbers.extend(min.iter().copied());
            numbers.extend(max.iter().copied());
        }
    }
    if let Some(prov) = &provenance {
        for entry in &prov.entries {
            if let ProvValue::Int(value) = &entry.value {
                numbers.push(*value);
            }
        }
    }
    numbers.sort_unstable();
    numbers.dedup();
    let number_index: HashMap<i64, u32> = numbers
        .iter()
        .enumerate()
        .map(|(index, value)| (*value, index as u32))
        .collect();

    // Secrets are read from the nodes, never copied (INF-08): the borrowed
    // slices below are all `reject_secret_copies` needs, and the encoder
    // reads the same bytes through `Prepared::secret_bytes()`.
    let secret_refs: Vec<&[u8]> = secret_slices(&nodes).collect();

    // Extensions: sorted by tag, unique tags, payloads preserved verbatim.
    let mut extensions: Vec<(u64, Vec<u8>)> = module.extensions().to_vec();
    extensions.sort_by_key(|(tag, _)| *tag);
    for window in extensions.windows(2) {
        if window[0].0 == window[1].0 {
            return Err(Error::Encode("duplicate extension tag"));
        }
    }

    // A secret copied into a binary surface cannot be redacted: there is no
    // marker that fits a 32-byte hash and no way to rewrite an opaque payload
    // without corrupting it. Refuse the encode instead of storing the copy.
    reject_secret_copies(
        module,
        &nodes,
        provenance.as_ref(),
        &extensions,
        &blobs,
        &secret_refs,
    )?;

    let prepared = Prepared {
        nodes,
        root,
        bindings,
        annotations: sorted_annotations(annotations, &string_index),
        provenance: provenance.map(sorted_provenance).transpose()?,
        strings,
        units,
        types,
        blobs,
        hashes,
        numbers,
        extensions,
        string_index,
        unit_index,
        type_index,
        blob_index,
        hash_index,
        number_index,
    };
    check_prepared_limits(&prepared, limits)?;
    Ok(prepared)
}

/// Refuse a prepared module whose emitted tables the decoder would refuse
/// under `limits` (R2-INF-ENC-02).
///
/// `prepare` used to enforce only the node count and the depth of the
/// INPUT arena (`validate_structure`) plus the post-promotion depth
/// (`check_combined_depth`): every other decode ceiling -- one 600 MiB
/// detached blob, one 17 MiB secret, one 65 MiB string, 5,000 provenance
/// entries, 65,537 extensions, 65,537 units -- encoded `Ok` and was
/// refused by default `decode()`. The check runs here, on the
/// already-canonical `Prepared` tables, so the numbers checked are
/// exactly the numbers that will be emitted and that the decoder will
/// count; a module that passes is decodable under the same profile by
/// construction, including the decode-materialisation budget
/// (`max_decoded_bytes`, INF-01). The charge is a
/// pure function of the emitted records, so
/// `check_prepared_decoded_budget` mirrors
/// `decode::check_decoded_budget` over the prepared tables
/// (R2-INF-ENC-02 review round 1, F2), term for term. The mirror was
/// closed by CAND-R2-INF-ENC-02-R3-MIRROR-01 (row 1307), which added the
/// Array, Interpolate, and SchemaField type-enum slot arms.
///
/// The kinds mirror the decoder's FIRST refusal for the same shape, so a
/// test asserting the decoder's kind sees the same kind from the
/// encoder: section counts use the section name, exactly as
/// `validate_counts` reports them (`"nodes"`, `"strings"`, `"blobs"`,
/// `"annotations"`, `"units"`, `"types"`, `"numbers"`, `"secrets"`,
/// `"hashes"`, `"extensions"`, `"bindings"`); the provenance section
/// byte length uses `"provenance"`, because `validate_counts` runs
/// before `check_provenance` and reports the section name first; the
/// byte totals use the detailed checks' kinds (`"string bytes"`,
/// `"blob bytes"`, `"blob size"`, `"secret bytes"`, `"provenance
/// entries"`); the provenance projection uses `"provenance projection
/// bytes"` with the `max_working_bytes` ceiling, exactly as
/// `check_provenance` charges it. The checks run in `validate_counts`
/// section order (nodes, strings, blobs, annotations, units, types,
/// numbers, secrets, provenance, hashes, extensions, bindings), with
/// each section's byte totals right after its count, so a module that
/// violates several ceilings reports the same first kind the decoder
/// would -- except for `"total bytes"`, which the decoder checks before
/// the counts but the encoder can only compute once the node tables are
/// built (`exact_image_size`); `"working bytes"`, which the encoder
/// checks with the tables in `check_emitted_limits` (`src/encode.rs`);
/// and the emitted-table counts (`"children"`, `"fields"`, `"parts"`,
/// `"edges"`, `"aux"`), which the encoder likewise checks only in
/// `check_emitted_limits`, after the prepared ceilings -- so a module
/// over both a prepared ceiling and an emitted-table ceiling reports
/// the prepared kind on encode and the emitted kind on decode (see the
/// next paragraph). All still refuse; only the reported first kind can
/// differ when a module violates several ceilings at once.
///
/// Counts the emitted tables do not carry are NOT checked here:
/// children, fields, parts, aux and edges need the built node tables,
/// so `check_emitted_limits` (`src/encode.rs`) checks them after
/// `build_node_tables` / `derive_edges`, from the same numbers emission
/// writes. Depth is checked mid-`prepare` by `check_combined_depth`,
/// on the post-promotion nodes. The node count IS checked here, on the
/// prepared nodes: promotion appends `Secret` nodes (one per literal
/// part of an interpolated locator), so the prepared count can exceed
/// the input count `validate_structure` saw (CAND-CANON03-NF-R1-F1 F3:
/// a 3-node module with a 2-part interpolated locator emits 5 nodes).
///
/// The check runs a second time at emission: `encode_prepared_into`
/// re-checks the same counts under the emission limits, right after
/// `exact_image_size` and before `check_emitted_limits`
/// (CAND-R2-INF-ENC-02-R3-DEF1), so a `Prepared` emitted under tighter
/// limits than it was prepared under is refused instead of emitted.
/// On the public path prepare and emission share one profile, so the
/// re-check is a no-op there; only a future crate-internal caller that
/// mixes profiles can trip it.
pub(crate) fn check_prepared_limits(prepared: &Prepared, limits: Limits) -> Result<()> {
    // One helper per refusal, so the kind and the limit travel together
    // and a new ceiling cannot silently report the wrong one.
    fn refuse_if_over(count: u64, limit: u64, kind: &'static str) -> Result<()> {
        if count > limit {
            return Err(Error::Limit { kind, limit });
        }
        Ok(())
    }
    refuse_if_over(
        prepared.nodes.len() as u64,
        limits.max_nodes as u64,
        "nodes",
    )?;
    refuse_if_over(
        prepared.strings.len() as u64,
        limits.max_strings as u64,
        "strings",
    )?;
    let mut string_bytes: u64 = 0;
    for text in &prepared.strings {
        string_bytes = string_bytes.saturating_add(text.len() as u64);
    }
    refuse_if_over(string_bytes, limits.max_string_bytes as u64, "string bytes")?;
    refuse_if_over(
        prepared.blobs.len() as u64,
        limits.max_blobs as u64,
        "blobs",
    )?;
    // The payload total is checked before any declared size: the decoder
    // walks the blob table ("blob bytes", validate.rs ~1390) before it
    // checks each node's declared size ("blob size", validate.rs ~1968),
    // so a payload blob over the ceiling -- whose size and bytes are the
    // same number, a double violation by construction -- is refused as
    // "blob bytes" on both sides.
    let mut blob_bytes: u64 = 0;
    for blob in &prepared.blobs {
        if blob.has_payload {
            blob_bytes = blob_bytes.saturating_add(blob.payload_len);
        }
    }
    refuse_if_over(blob_bytes, limits.max_blob_bytes as u64, "blob bytes")?;
    // The declared size is held to the same ceiling as a materialised
    // payload (see the decoder's node check): a detached blob may declare
    // its full size, and that claim is part of the module. The size is
    // read off the NODES, not the blob table: two detached blobs sharing
    // one hash merge into one table entry (R2-INF-ENC-01), so the entry's
    // stored size is the survivor's, while each node's declared size is
    // what the decoder's node check reads.
    for node in &prepared.nodes {
        if let Inode::Blob { size, .. } = node {
            refuse_if_over(*size, limits.max_blob_bytes as u64, "blob size")?;
        }
    }
    refuse_if_over(
        prepared.annotations.len() as u64,
        limits.max_annotations as u64,
        "annotations",
    )?;
    refuse_if_over(
        prepared.units.len() as u64,
        limits.max_units as u64,
        "units",
    )?;
    refuse_if_over(
        prepared.types.len() as u64,
        limits.max_types as u64,
        "types",
    )?;
    refuse_if_over(
        prepared.numbers.len() as u64,
        limits.max_numbers as u64,
        "numbers",
    )?;
    refuse_if_over(
        prepared.secret_count() as u64,
        limits.max_secrets as u64,
        "secrets",
    )?;
    let mut secret_bytes: u64 = 0;
    for bytes in prepared.secret_bytes() {
        secret_bytes = secret_bytes.saturating_add(bytes.len() as u64);
    }
    refuse_if_over(secret_bytes, limits.max_secret_bytes as u64, "secret bytes")?;
    // The provenance section count is a byte length, not an entry count
    // (see `encode_provenance`): header plus one entry record each.
    let (prov_bytes, prov_entries) = match &prepared.provenance {
        Some(prov) => (
            (PROV_HEADER_SIZE as u64)
                .saturating_add((prov.entries.len() as u64).saturating_mul(PROV_ENTRY_SIZE as u64)),
            prov.entries.len() as u64,
        ),
        None => (0, 0),
    };
    refuse_if_over(prov_bytes, limits.max_prov_bytes as u64, "provenance")?;
    refuse_if_over(
        prov_entries,
        limits.max_prov_entries as u64,
        "provenance entries",
    )?;
    refuse_if_over(
        prepared.hashes.len() as u64,
        limits.max_hashes as u64,
        "hashes",
    )?;
    refuse_if_over(
        prepared.extensions.len() as u64,
        limits.max_extensions as u64,
        "extensions",
    )?;
    // R2-INF-LAY-01: the encode side refuses what the same-profile decoder
    // refuses (ENC-02 symmetry). Extension payloads get the same two
    // ceilings as the decoder's `check_extensions` (validate.rs): one
    // payload past `max_extension_payload_bytes`, or the sum past
    // `max_extension_bytes`, is refused with kind "extension bytes" -- the
    // same kind on both sides, in the same count-then-bytes order as blobs
    // above. This runs before the decoded-budget check below, so an
    // oversized extension reports "extension bytes", not "decoded bytes".
    let mut extension_bytes: u64 = 0;
    for (_, payload) in &prepared.extensions {
        refuse_if_over(
            payload.len() as u64,
            limits.max_extension_payload_bytes as u64,
            "extension bytes",
        )?;
        extension_bytes = extension_bytes.saturating_add(payload.len() as u64);
    }
    refuse_if_over(
        extension_bytes,
        limits.max_extension_bytes as u64,
        "extension bytes",
    )?;
    // The bindings section count includes the root entry the wire always
    // writes first, so the span count is one past the binding count.
    refuse_if_over(
        prepared.bindings.len() as u64 + 1,
        limits.max_bindings as u64,
        "bindings",
    )?;
    // The provenance projection (`check_provenance`): the bytes
    // `provenance()` would materialise -- producer, model and tool up
    // front, then one key plus one `Text` value plus one `ProvEntry`
    // struct per entry. A flood of entries sharing one long string
    // projects far past the string heap, so the section byte ceiling
    // above does not imply this one. Charged exactly as the decoder
    // charges it, against the same `max_working_bytes` ceiling.
    if let Some(prov) = &prepared.provenance {
        let mut projected: u64 = 0;
        for text in [&prov.producer, &prov.model, &prov.tool]
            .into_iter()
            .flatten()
        {
            projected = projected.saturating_add(text.len() as u64);
        }
        if projected > limits.max_working_bytes {
            return Err(Error::Limit {
                kind: "provenance projection bytes",
                limit: limits.max_working_bytes,
            });
        }
        for entry in &prov.entries {
            projected = projected.saturating_add(entry.key.len() as u64);
            if let ProvValue::Text(text) = &entry.value {
                projected = projected.saturating_add(text.len() as u64);
            }
            projected = projected.saturating_add(std::mem::size_of::<ProvEntry>() as u64);
            if projected > limits.max_working_bytes {
                return Err(Error::Limit {
                    kind: "provenance projection bytes",
                    limit: limits.max_working_bytes,
                });
            }
        }
    }
    // R2-INF-ENC-02 review round 1, F2: the decoded-bytes budget, last --
    // see `check_prepared_decoded_budget` for the ordering reason.
    check_prepared_decoded_budget(prepared, limits)?;
    Ok(())
}

/// Refuse a prepared module whose decoded form would exceed
/// `Limits::max_decoded_bytes` (R2-INF-ENC-02 review round 1, F2).
///
/// `check_prepared_limits` used to check 24 of the 25 `Limits` fields;
/// the decoded-bytes charge lived only in `decode::check_decoded_budget`
/// (`src/decode.rs`), so a module whose per-use charge exceeded the
/// ceiling encoded `Ok` and was refused by the decoder -- two `Str`
/// nodes sharing a 600 KiB string under `Limits::strict()`, or a single
/// 512 MiB payload blob under the defaults (`max_blob_bytes` 512 MiB vs
/// `max_decoded_bytes` 256 MiB). The charge is a pure function of the
/// emitted records, so it is mirrored here over `Prepared`, term for term
/// with `decode::check_decoded_budget` (CAND-R2-INF-ENC-02-R3-MIRROR-01,
/// row 1307, closed the mirror by adding the Array, Interpolate, and
/// SchemaField type-enum slot arms). A string referenced by N
/// nodes is charged N times, a blob payload once per `Blob` node that
/// carries it, a named unit once per `Quantity` node (a built-in unit
/// charges 0, exactly as `Validated::unit_name_len` reports it), a
/// type-enum member's `String` slot plus its text once per `SchemaField`
/// that names the type, one `NodeId` per `Array` child, one `InterpPart`
/// per `Interpolate` part, a constraint enum item's `String` slot plus its
/// text per item, and one record struct per
/// annotation (`Annotation`), provenance entry (`ProvEntry`), table field
/// (`(String, NodeId)`), binding (24 + 32 bytes on 64-bit) and extension
/// (`(u64, Vec<u8>)`). The two functions must stay in sync: any
/// payload-carrying arm added to one needs the same arm in the other (see
/// also `InfinityModule::decoded_payload_bytes`, which counts payload
/// bytes only and deliberately omits the struct charges -- do not copy
/// its arms blindly). The check runs last in `check_prepared_limits`,
/// after every structural ceiling, because the decoder reports
/// structural refusals before the decoded budget (`decode_validated` runs
/// the budget after `Validated::new` completes), so a module violating
/// several ceilings reports the same first kind on both sides. A tainted
/// blob never reaches here with a payload (`prepare` refuses it), and a
/// payload-less or empty-payload node charges 0, exactly as the decoder
/// charges the (zero-length) blob-table entry for it.
fn check_prepared_decoded_budget(prepared: &Prepared, limits: Limits) -> Result<()> {
    let budget = limits.max_decoded_bytes;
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
    for node in &prepared.nodes {
        match node {
            Inode::Str(text) | Inode::Ident(text) => {
                charge(&mut total, text.len() as u64)?;
            }
            Inode::Quantity {
                unit: UnitTag::Named(name),
                ..
            } => {
                charge(&mut total, name.len() as u64)?;
            }
            Inode::Array { elements } => {
                // CAND-R2-INF-ENC-02-R3-MIRROR-01 (row 1307): every child
                // materialises one `NodeId` in the elements Vec, charged
                // per child, exactly as `decode::check_decoded_budget`
                // charges it (kind 7).
                for _ in elements {
                    charge(&mut total, std::mem::size_of::<NodeId>() as u64)?;
                }
            }
            Inode::Table { fields } | Inode::SchemaTable { fields, .. } => {
                for (name, _) in fields {
                    charge(&mut total, std::mem::size_of::<(String, NodeId)>() as u64)?;
                    charge(&mut total, name.len() as u64)?;
                }
            }
            Inode::Secret(secret) => {
                charge(&mut total, secret.expose().len() as u64)?;
            }
            Inode::Env { name, .. } => {
                charge(&mut total, name.len() as u64)?;
            }
            Inode::Interpolate { parts } => {
                for part in parts {
                    // CAND-R2-INF-ENC-02-R3-MIRROR-01 (row 1307): every part
                    // materialises one `InterpPart` in the parts Vec, charged
                    // per part on top of the literal text, exactly as
                    // `decode::check_decoded_budget` charges it (kind 14).
                    charge(&mut total, std::mem::size_of::<InterpPart>() as u64)?;
                    if let InterpPart::Literal(text) = part {
                        charge(&mut total, text.len() as u64)?;
                    }
                }
            }
            Inode::Constrained { constraint, .. } => match constraint {
                Constraint::Enum(items) => {
                    for item in items {
                        // CAND-R2-INF-DEC-03-R3-F1-R1-F1 (HIGH): every item
                        // materialises one `String` in the decoded
                        // `Vec<String>`, charged per item on top of the item
                        // text, exactly as `decode::check_decoded_budget`
                        // charges it (kind 17).
                        charge(&mut total, std::mem::size_of::<String>() as u64)?;
                        charge(&mut total, item.len() as u64)?;
                    }
                }
                Constraint::Pattern(text) | Constraint::Custom(text) => {
                    charge(&mut total, text.len() as u64)?;
                }
                Constraint::MinMax { .. } | Constraint::Odd => {}
            },
            Inode::Patch(op) => match op {
                PatchOp::Set { path, .. } | PatchOp::Remove { path } => {
                    charge(&mut total, path.len() as u64)?;
                }
                PatchOp::Rename { from, to } => {
                    charge(&mut total, from.len() as u64)?;
                    charge(&mut total, to.len() as u64)?;
                }
            },
            Inode::SchemaField(spec) => {
                if let TypeSpec::Enum(items) = &spec.typ {
                    for item in items {
                        // CAND-R2-INF-ENC-02-R3-MIRROR-01 (row 1307): every
                        // member materialises one `String` per referencing
                        // field, charged per member on top of the member text,
                        // exactly as `decode::check_decoded_budget` charges
                        // its per-type figure (kind 19).
                        charge(&mut total, std::mem::size_of::<String>() as u64)?;
                        charge(&mut total, item.len() as u64)?;
                    }
                }
                if let Some(deprecated) = &spec.deprecated {
                    charge(&mut total, deprecated.len() as u64)?;
                }
            }
            Inode::Blob {
                media_type,
                payload,
                ..
            } => {
                charge(&mut total, media_type.len() as u64)?;
                charge(
                    &mut total,
                    payload.as_ref().map_or(0, |bytes| bytes.len() as u64),
                )?;
            }
            _ => {}
        }
    }
    for annotation in &prepared.annotations {
        charge(&mut total, std::mem::size_of::<Annotation>() as u64)?;
        match &annotation.kind {
            AnnotationKind::Intent(text) => {
                charge(&mut total, text.len() as u64)?;
            }
            AnnotationKind::Constraint { source, .. } => {
                charge(&mut total, source.len() as u64)?;
            }
            AnnotationKind::AiImmutable(_) => {}
        }
    }
    for (name, _) in &prepared.bindings {
        charge(&mut total, std::mem::size_of::<(&str, NodeId)>() as u64)?;
        charge(&mut total, std::mem::size_of::<(String, NodeId)>() as u64)?;
        charge(&mut total, name.len() as u64)?;
    }
    if let Some(prov) = &prepared.provenance {
        for text in [&prov.producer, &prov.model, &prov.tool]
            .into_iter()
            .flatten()
        {
            charge(&mut total, text.len() as u64)?;
        }
        for entry in &prov.entries {
            charge(&mut total, entry.key.len() as u64)?;
            if let ProvValue::Text(text) = &entry.value {
                charge(&mut total, text.len() as u64)?;
            }
            charge(&mut total, std::mem::size_of::<ProvEntry>() as u64)?;
        }
    }
    for (_, payload) in &prepared.extensions {
        charge(&mut total, std::mem::size_of::<(u64, Vec<u8>)>() as u64)?;
        charge(&mut total, payload.len() as u64)?;
    }
    Ok(())
}

fn normalize(node: &Inode) -> Inode {
    match node {
        Inode::Float(value) => Inode::Float(canonical_f64(*value)),
        Inode::Table { fields } => {
            let mut fields = fields.clone();
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            Inode::Table { fields }
        }
        Inode::SchemaTable { fields, closed } => {
            let mut fields = fields.clone();
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            Inode::SchemaTable {
                fields,
                closed: *closed,
            }
        }
        Inode::SchemaField(spec) => Inode::SchemaField(SchemaFieldSpec {
            typ: normalize_type(&spec.typ),
            ..spec.clone()
        }),
        Inode::Constrained {
            target,
            constraint: Constraint::Enum(items),
        } => {
            let mut items = items.clone();
            items.sort();
            Inode::Constrained {
                target: *target,
                constraint: Constraint::Enum(items),
            }
        }
        other => other.clone(),
    }
}

/// Marker substituted for secret material in every projection and in metadata
/// that is copied verbatim into exports.
pub const SECRET_MARKER: &str = "***SECRET***";

/// Replace secret material inside free text (annotations, provenance, model
/// names).
///
/// Every non-empty secret is replaced wherever it appears, at any length: a copy
/// that survives canonicalization is stored in the image, and the projections
/// would then have to hide bytes the image itself carries.
///
/// One rule keeps the result a fixpoint: when any secret also occurs inside
/// [`SECRET_MARKER`] (`S`, `*`, `SECRET`), inserting the marker would reintroduce
/// that secret, and a second canonicalization pass would then change the text
/// again. In that case the whole text collapses to the marker, which is the one
/// value the rule maps to itself.
/// Redact free text for an image, refusing the one case the marker cannot
/// represent.
///
/// When a secret is a substring of [`SECRET_MARKER`], inserting the marker would
/// publish that secret as part of the text the image stores. There is no safe
/// substitution, so the encode fails instead of writing it.
/// [`try_redact_text`] drawing on one cumulative budget.
///
/// The per-call ceiling alone lets N metadata strings multiply it; `prepare`
/// shares one budget across annotations and provenance.
pub(crate) fn try_redact_text_with(
    text: &str,
    secrets: &[String],
    budget: &std::cell::Cell<usize>,
) -> Result<String> {
    // Every pass scans each secret once; a module with a million secrets and a
    // megabyte of prose would otherwise spend hours inside the encoder. The
    // estimate is charged before the first scan.
    let cost = redaction_cost(text, secrets);
    let remaining = budget.get();
    if cost > remaining {
        return Err(Error::Limit {
            kind: "redaction scan bytes",
            limit: MAX_REDACTION_SCAN_BYTES as u64,
        });
    }
    budget.set(remaining - cost);
    let marker_tainted = secrets
        .iter()
        .any(|secret| !secret.is_empty() && SECRET_MARKER.contains(secret.as_str()));
    if marker_tainted
        && secrets
            .iter()
            .any(|secret| !secret.is_empty() && text.contains(secret.as_str()))
    {
        return Err(Error::Encode("a secret occurs inside the redaction marker"));
    }
    Ok(redact_text(text, secrets))
}

/// Largest `secrets x text x passes` product one redaction may scan.
pub(crate) const MAX_REDACTION_SCAN_BYTES: usize = 64 << 20;

/// Upper bound on the comparisons one redaction performs.
///
/// The length is floored at one: an empty string still costs one `contains` per
/// secret per pass, and charging zero let a module with many empty annotations
/// and a large secret table spend unbounded CPU for free.
pub(crate) fn redaction_cost(text: &str, secrets: &[String]) -> usize {
    const PASSES: usize = 8;
    secrets
        .len()
        .saturating_mul(text.len().max(1))
        .saturating_mul(PASSES)
}

pub(crate) fn redact_text(text: &str, secrets: &[String]) -> String {
    // The infallible form is used by projections: when the scan would be
    // unbounded, redact the whole value instead of scanning it.
    let marker_tainted = secrets
        .iter()
        .any(|secret| !secret.is_empty() && SECRET_MARKER.contains(secret.as_str()));
    if redaction_cost(text, secrets) > MAX_REDACTION_SCAN_BYTES {
        // Over budget, the whole value collapses to the placeholder. When the
        // marker itself contains a secret, that placeholder is the empty string.
        return if marker_tainted {
            String::new()
        } else {
            SECRET_MARKER.to_string()
        };
    }
    // The intermediate buffer holds the text *before* every replacement, which
    // is exactly where a secret still sits: each pass allocates a new string and
    // drops the old one, so wrap it and let `Zeroizing` overwrite the freed
    // block instead of leaving it for the next allocation.
    let mut out = zeroize::Zeroizing::new(text.to_string());
    // A replacement can create a new secret by joining the text around it
    // (`hid` + `***SECRET***` + `den` is a secret again), so a pass repeats
    // until the text is clean. Every pass either removes an occurrence, collapses
    // to the marker, or is bounded by the loop; the final fallback is the marker,
    // which no rule can make dirty again when the marker itself is clean.
    for _ in 0..8 {
        let mut matched: Vec<&String> = secrets
            .iter()
            .filter(|secret| !secret.is_empty() && out.contains(secret.as_str()))
            .collect();
        if matched.is_empty() {
            return out.to_string();
        }
        if marker_tainted {
            // The marker itself contains a secret, so inserting it would publish
            // that secret. The only replacement that never contains one is the
            // empty string; the fallible encoder path refuses instead.
            return String::new();
        }
        // Longest first, then lexicographic: the result does not depend on the
        // order of the secret table.
        matched.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for secret in matched {
            out = zeroize::Zeroizing::new(out.replace(secret.as_str(), SECRET_MARKER));
        }
    }
    SECRET_MARKER.to_string()
}

fn redact_provenance(
    mut prov: Provenance,
    secrets: &[String],
    budget: &std::cell::Cell<usize>,
) -> Result<Provenance> {
    // The validator refuses an empty producer; the encoder must not emit one.
    if prov.producer.as_deref() == Some("") {
        return Err(Error::Encode("empty provenance producer"));
    }
    if secrets.is_empty() {
        return Ok(prov);
    }
    prov.producer = prov
        .producer
        .map(|text| try_redact_text_with(&text, secrets, budget))
        .transpose()?;
    prov.model = prov
        .model
        .map(|text| try_redact_text_with(&text, secrets, budget))
        .transpose()?;
    prov.tool = prov
        .tool
        .map(|text| try_redact_text_with(&text, secrets, budget))
        .transpose()?;
    for entry in &mut prov.entries {
        // Keys live in the string heap too: a copy there would be stored in the
        // image even though the projections hide it.
        entry.key = try_redact_text_with(&entry.key, secrets, budget)?;
        if let ProvValue::Text(text) = &entry.value {
            entry.value = ProvValue::Text(try_redact_text_with(text, secrets, budget)?);
        }
    }
    Ok(prov)
}

/// Largest amount of extension-payload scanning one encode may do, in bytes
/// compared. A producer with many secrets and many large payloads is refused
/// rather than allowed to turn the encode into a quadratic job.
pub(crate) const MAX_SECRET_SCAN_BYTES: usize = 64 << 20;

/// Refuse a provenance hash or extension payload that carries a secret literal.
///
/// Provenance text is redacted by [`redact_provenance`]; a hash value and an
/// opaque extension are binary, so redaction cannot apply. The encoder refuses
/// them, which keeps the invariant "a secret is not published" true for the
/// stored image as well as for every projection.
fn reject_secret_copies(
    module: &InfinityModule,
    nodes: &[Inode],
    provenance: Option<&Provenance>,
    extensions: &[(u64, Vec<u8>)],
    blobs: &[BlobPayload],
    secrets: &[&[u8]],
) -> Result<()> {
    if secrets.is_empty() {
        return Ok(());
    }
    let hash_secrets: std::collections::BTreeSet<&[u8]> = secrets
        .iter()
        .filter(|secret| secret.len() == 32)
        .copied()
        .collect();
    // A blob hash is published verbatim by every projection. A hash that
    // copies a 32-byte secret would publish it there, exactly like a
    // provenance hash, so it is refused at the source.
    for node in module.nodes() {
        if let Inode::Blob { hash, .. } = node {
            if hash_secrets.contains(hash.as_slice()) {
                return Err(Error::Encode("blob hash equals a secret"));
            }
        }
    }
    if let Some(provenance) = provenance {
        if let Some(parent) = provenance.parent {
            if hash_secrets.contains(parent.as_slice()) {
                return Err(Error::Encode("provenance parent equals a secret"));
            }
        }
        for entry in &provenance.entries {
            if let ProvValue::Hash(hash) = &entry.value {
                if hash_secrets.contains(hash.as_slice()) {
                    return Err(Error::Encode("provenance hash equals a secret"));
                }
            }
        }
    }
    let mut work = 0usize;
    // An extension is opaque bytes; a materialised blob payload is the same kind
    // of surface (a tainted blob stores no payload, so it is skipped). The
    // diagnostic names the surface the caller can act on.
    for (_, payload) in extensions {
        scan_payload(
            payload,
            secrets,
            &mut work,
            "extension payload carries a secret literal",
        )?;
    }
    // The scan runs over the deduplicated table, not over the nodes:
    // a payload shared by N nodes is scanned once, so the charge
    // (`MAX_SECRET_SCAN_BYTES`) is per distinct payload, as before.
    // A `has_payload` entry whose bytes do not resolve is an encoder
    // fault, not a scan to skip: skipping it would publish a payload
    // that was never checked for secret copies.
    for blob in blobs {
        if blob.has_payload {
            let payload = blob
                .payload_in(nodes)
                .ok_or(Error::Encode("blob payload missing from prepared module"))?;
            scan_payload(
                payload,
                secrets,
                &mut work,
                "blob payload carries a secret literal",
            )?;
        }
    }
    Ok(())
}

/// One opaque payload against every secret, charged by bytes compared.
fn scan_payload(
    payload: &[u8],
    secrets: &[&[u8]],
    work: &mut usize,
    reason: &'static str,
) -> Result<()> {
    for &secret in secrets {
        if secret.is_empty() || secret.len() > payload.len() {
            continue;
        }
        // One pass costs the payload length (first-byte filter), plus a full
        // compare at each candidate position. Charging both is the real work: a
        // worst-case `windows()` sweep is m times this, and charging only the
        // pass let a 64 KiB prefix-matching secret burn 61 GB of comparisons.
        *work = work.saturating_add(payload.len());
        if *work > MAX_SECRET_SCAN_BYTES {
            return Err(Error::Limit {
                kind: "secret copy scan bytes",
                limit: MAX_SECRET_SCAN_BYTES as u64,
            });
        }
        let first = secret[0];
        let mut at = 0usize;
        while at + secret.len() <= payload.len() {
            if payload[at] == first {
                *work = work.saturating_add(secret.len());
                if *work > MAX_SECRET_SCAN_BYTES {
                    return Err(Error::Limit {
                        kind: "secret copy scan bytes",
                        limit: MAX_SECRET_SCAN_BYTES as u64,
                    });
                }
                if &payload[at..at + secret.len()] == secret {
                    return Err(Error::Encode(reason));
                }
            }
            at += 1;
        }
    }
    Ok(())
}

fn normalize_type(typ: &TypeSpec) -> TypeSpec {
    match typ {
        // An enum is a set: sort once here so every later pass (the annotation
        // key, the type table) sees one order.
        TypeSpec::Enum(members) => {
            let mut members = members.clone();
            members.sort();
            TypeSpec::Enum(members)
        }
        other => other.clone(),
    }
}

/// Whole secrets that stored metadata prose is redacted against.
///
/// A `Secret` node's bytes, plus a `SecretRef` whose locator resolves to one
/// `Str`/`Ident`. An interpolated locator contributes fragments of the secret
/// expression; those are hidden from the string heap by promotion and from
/// every export by `interop`, but they are not stored-metadata redaction
/// targets: a one-byte fragment would rewrite any prose that contains that
/// byte, and a fragment inside `***SECRET***` would refuse the module.
fn storage_secret_texts(nodes: &[Inode]) -> Vec<String> {
    let count = nodes.len();
    let mut out: Vec<String> = nodes
        .iter()
        .filter_map(|node| match node {
            Inode::Secret(secret) => Some(String::from_utf8_lossy(secret.expose()).into_owned()),
            _ => None,
        })
        .collect();
    // Mirror promotion exactly: every `Str`/`Ident` in locator material is
    // secret material, including one inside an expression. `InterpPart::Literal`
    // is excluded here (it is handled by the fragment refusal), because a
    // fragment must not rewrite prose. One visited set keeps this linear; the
    // previous per-ref `resolve_locator` missed expression literals and was
    // quadratic in a long chain.
    let mut visited = vec![false; count];
    let mut stack: Vec<NodeId> = nodes
        .iter()
        .filter_map(|node| match node {
            Inode::SecretRef { locator } => Some(*locator),
            _ => None,
        })
        .collect();
    while let Some(id) = stack.pop() {
        if id.index() >= count || visited[id.index()] {
            continue;
        }
        visited[id.index()] = true;
        match &nodes[id.index()] {
            Inode::Str(text) | Inode::Ident(text) => out.push(text.clone()),
            _ => {}
        }
        stack.extend(nodes[id.index()].children());
    }
    out.sort();
    out.dedup();
    out
}

/// Minimum fragment length (in bytes) the encode veto applies to on
/// surfaces that are never redacted (R2-INF-CANON-03 (b)): a 1-byte
/// (or 2/3-byte) substring match is not a copy of secret material in
/// any meaningful sense -- an ordinary label such as `"data"` contains
/// `"a"` -- so below-floor fragments cannot veto an encode there. The
/// floor is on the check, not on the secret: below-floor fragments stay
/// secret material for exports (`interop::secret_texts` collects every
/// locator literal with no floor), and a genuinely stored fragment of at
/// least this length still vetoes. Stored metadata prose (annotations,
/// provenance, deprecation notes) does NOT carry the floor -- see
/// [`contains_fragment_any`]: a fragment there breaks the canonical
/// fixed point on re-encode.
const MIN_FRAGMENT_LEN: usize = 4;

/// Whether `text` contains any promoted locator fragment of at least
/// [`MIN_FRAGMENT_LEN`] bytes, or at least two counted fragment matches
/// from one interpolation (the chunk-proof rule -- see
/// [`contains_chunked_fragments`]).
///
/// Used for structural text (labels, bindings, identifiers, constraint
/// strings, interpolation literals, expression subtrees) -- surfaces
/// the encoder never redacts, so a below-floor match cannot change the
/// image on re-encode. (An exact match against a stored secret is still
/// refused, by the whole-secret heap check, on the first encode.)
///
/// Residual, stated explicitly, PER INTERPOLATION and PER TEXT (see
/// also `reject_chunked_fragments_across_heap` for the per-image
/// aggregation, rework 2, F3, narrowed rework 3, F-B): a structural
/// text may still contain a single counted below-floor fragment
/// (2-3 bytes) from one interpolation, plus any number of 1-byte
/// fragments -- one counted fragment alone is not a copy of secret
/// material in any meaningful sense, and refusing it reintroduces the
/// R2-INF-CANON-03 (b) over-broadness (an ordinary label such as
/// `"data"` contains `"a"`). Two counted matches from the same
/// interpolation refuse even below the floor, because their join
/// reassembles secret material -- except that a 1-byte fragment never
/// counts toward a combination (rework 2, F2). The ordered
/// concatenation of an interpolation's literal parts is itself a
/// fragment (the skeleton, rework 3, F-A): a text containing it
/// refuses when it is at least [`MIN_FRAGMENT_LEN`] bytes, and it
/// counts as a fragment of its own length in the chunk rule -- so a
/// 2-3 byte skeleton refuses together with a counted part it
/// contains, while a text holding only a 2-3 byte skeleton whose
/// parts are all 1 byte still encodes. What no substring rule can
/// catch -- the remaining residual -- is a PERMUTED reassembly
/// (the parts in a different order, e.g. `"bcda"` for
/// `secret("a"+x+"b"+y+"c"+z+"d")`), and a skeleton split across
/// heap entries whose parts are all below the per-image floor
/// (rework 3, F-B), so no single stored text contains it. Fragments
/// from different interpolations do not combine. The fragments carry
/// their source interpolation id for exactly this check (see
/// `prepare`).
///
/// Fragment sources are `Interpolate` literal parts ONLY. A `Binary` /
/// `Unary` (or any other expression) locator operand is promoted to a
/// whole `Secret` node and is NOT a fragment source (see
/// `promote_secret_locators`), so a structural text may carry the
/// operands' joined literal at any length -- a separate documented
/// residual (CAND-CANON03-RW1-B1), not the single-fragment residual
/// above.
///
/// Every scan below is charged to the shared fragment-scan budget
/// ([`MAX_FRAGMENT_SCAN_BYTES`]); when it is spent the encode is
/// refused with `Error::Limit { kind: "fragment scan" }`. A fragment
/// skipped by a length floor is still charged for the iteration
/// (`text.len()`, floored at one) before it is skipped
/// (CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1), so the floors bound
/// what a fragment can veto, never what the veto can cost.
fn contains_fragment(
    text: &str,
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<bool> {
    for (_, fragment) in fragments {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1: charge the skipped
        // iteration BEFORE the floor check can skip it: below-floor
        // fragments never reach the scan charge below, so an uncharged
        // `continue` here let each stored label iterate the whole
        // fragment list for free (2.k.N against a budget that stayed
        // full). The scan charge already pays the iteration for
        // fragments that reach it, so only the skipped iteration is
        // charged here -- one charge per iteration, never two.
        if fragment.len() < MIN_FRAGMENT_LEN {
            charge_fragment_scan(budget, text.len().max(1))?;
            continue;
        }
        charge_fragment_scan(budget, text.len().saturating_add(fragment.len()))?;
        if text.contains(fragment.as_str()) {
            return Ok(true);
        }
    }
    contains_chunked_fragments(text, fragments, budget)
}

/// Largest amount of fragment scanning one encode may do, in bytes compared
/// (CAND-CANON03-NF-R1-F1).
///
/// The fragment veto (`contains_fragment`, `contains_chunked_fragments`,
/// `reject_chunked_fragments_across_heap`, `contains_fragment_any`) scans
/// every stored text against every promoted literal part, so its cost is
/// labels x fragments x text length -- a 32k x 32k module spent ~67 s in
/// `prepare` on the base (release probe, 2026-11-22) before the veto could
/// answer. One cumulative budget for the whole veto, shared across the
/// per-text and per-image passes like the redaction budget
/// (`MAX_REDACTION_SCAN_BYTES`): when it is exhausted the encode is
/// refused with `Error::Limit { kind: "fragment scan" }`, which the
/// canonicality proof propagates as a limit, not a not-canonical verdict
/// (`src/validate.rs` maps `Error::Limit` through unchanged).
///
/// The charge is the linear scan bound of one substring search --
/// `text.len() + fragment.len()`, floored at one -- because Rust's
/// substring search is linear worst-case (Two-Way for long needles,
/// memchr for short ones); a single call can never cost more than that
/// up to a constant. The budget is 4x the sibling scan budgets
/// (`MAX_SECRET_SCAN_BYTES`, `MAX_REDACTION_SCAN_BYTES` are 64 MiB):
/// those charge a one-dimensional scan, while this one multiplies two
/// independent dimensions (labels x fragments), so the same wall-time
/// bound needs the larger byte budget. At the measured ~20 ns per
/// short-text scan, 256 MiB bounds the veto at well under a second of
/// scanning; a module with 10k labels and 100 fragments charges ~30 MB
/// and still encodes, while the 32k x 32k probe shape charges ~96 GB
/// and is refused once the budget is spent.
pub(crate) const MAX_FRAGMENT_SCAN_BYTES: usize = 256 << 20;

/// Largest number of promoted fragments one encode may carry
/// (CAND-CANON03-NF-R1-F1).
///
/// The fragment list clones every literal part of every interpolated
/// secret locator, plus one skeleton per interpolation, and promotion
/// appends a `Secret` node per part, so an uncapped list is itself an
/// allocation and arena blowup. The cap is 2x `Limits::default().max_parts`:
/// any image the default decoder accepts has at most one fragment per
/// literal part plus at most one skeleton per interpolation, and an
/// interpolation with literals contributes at least one part, so its
/// fragment count is at most twice its part count -- the cap can never
/// refuse a default-decodable image. A caller-built module past it is
/// refused with `Error::Limit { kind: "fragment scan" }`.
pub(crate) const MAX_FRAGMENT_COUNT: usize = 1 << 23;

/// Charge `bytes` of fragment scanning against the shared veto budget.
///
/// Refuses with `Error::Limit { kind: "fragment scan" }` when the charge
/// would exhaust the budget. The charge is taken BEFORE the scan it pays
/// for, so the refusal stops the quadratic work instead of accounting
/// for it after the fact.
fn charge_fragment_scan(budget: &std::cell::Cell<usize>, bytes: usize) -> Result<()> {
    let bytes = bytes.max(1);
    let remaining = budget.get();
    if bytes > remaining {
        return Err(Error::Limit {
            kind: "fragment scan",
            limit: MAX_FRAGMENT_SCAN_BYTES as u64,
        });
    }
    budget.set(remaining - bytes);
    Ok(())
}

/// Refuse a fragment list past [`MAX_FRAGMENT_COUNT`].
///
/// Kept separate from `promote_secret_locators` so the boundary is
/// unit-testable without building a multi-million-part module.
fn check_fragment_count(count: usize) -> Result<()> {
    if count > MAX_FRAGMENT_COUNT {
        return Err(Error::Limit {
            kind: "fragment scan",
            limit: MAX_FRAGMENT_COUNT as u64,
        });
    }
    Ok(())
}

/// Whether `text` contains at least two *counted* fragment matches from
/// one interpolation (R2-INF-CANON-03 rework 1, H3 -- the chunk-proof
/// rule; rework 2, F2/F4).
///
/// The 4-byte floor is applied per fragment, so splitting one secret
/// literal into short parts (`secret("hun"+"ter"+"2"+...)`) defeats the
/// single-fragment check while the joined literal still lands in the
/// image. A structural text holding two or more counted matches from one
/// interpolation holds the join, so it refuses. Counting is by
/// OCCURRENCES, not distinct texts (rework 2, F4): a repeated part
/// (`secret("ab"+x+"ab")`) counts once per occurrence, capped at how
/// many times that text occurs among the interpolation's parts, so
/// `"abab"` refuses while `"xabx"` (one occurrence) still encodes.
/// Fragments shorter than 2 bytes NEVER count toward a combination
/// (rework 2, F2): a 1-byte match is meaningless -- the floor's own
/// rationale -- and counting one would reintroduce the R2-INF-CANON-03
/// (b) over-broadness (`secret("sk-"+key+"-"+tenant)` plus
/// `Str("risk-assessment")` refused on `"sk-"` plus `"-"`). A lone
/// 1-byte part therefore stays in the documented residual: only a
/// below-floor fragment of at least 2 bytes can combine, and a single
/// such fragment still encodes. The literal skeleton (rework 3, F-A)
/// is a fragment like any other here: it counts as a fragment of its
/// own length, so a 2-3 byte skeleton plus a counted part it contains
/// counts two -- that is how a text holding the whole short literal
/// sequence refuses. Empty fragments never count (every text
/// contains `""`). Containment is substring, not adjacency: the parts
/// need not sit next to each other in the text. Fragments from different
/// interpolations never combine here -- that is the documented residual,
/// not a missed case.
///
/// Cost: grouping is one `BTreeMap` keyed by source interpolation, so
/// grouping is linear in the fragment list (CAND-CANON03-NF-R1-F1: the
/// old `seen.iter_mut().find` was linear in the number of distinct
/// sources per fragment -- quadratic in sources -- and this function
/// rebuilds the grouping once per stored text). Within one source,
/// multiplicity is counted in one linear pass over the grouped
/// fragments (`BTreeMap<&str, usize>`,
/// CAND-R2-INF-CANON03-NF-R1-F1-R1-F1): the old `Vec` + `contains`
/// dedup was O(k^2) per source and the per-distinct-text
/// `filter().count()` multiplicity recomputed it per distinct text --
/// also O(k^2) -- and neither was charged. Each grouped fragment
/// charges one unit to the budget before it is grouped, so the dedup
/// work is paid for as it is built. A fragment skipped by the 2-byte
/// floor is charged `text.len()` (floored at one) for the iteration
/// before it is skipped (CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1),
/// so the floor bounds what a fragment can combine, never what the
/// pass can cost. Every substring scan is charged to the shared
/// fragment-scan budget ([`MAX_FRAGMENT_SCAN_BYTES`]), so the per-text
/// pass is bounded by the budget, not by labels x fragments: when the
/// budget is spent the encode is refused with
/// `Error::Limit { kind: "fragment scan" }`.
/// Sources are visited in ascending `NodeId` order (`BTreeMap`), so
/// which refusal surfaces first when the budget runs out mid-count is
/// a function of the input alone, not of hash iteration order
/// (CAND-R2-INF-CANON03-NF-R1-F1-R1-L5: with a `HashMap` the same
/// boundary input returned the fragment veto or `Limit` depending on
/// which source was counted first). The rule itself is an OR over
/// sources (any source reaching two counted matches refuses); the
/// ordering only pins which code a boundary input gets.
fn contains_chunked_fragments(
    text: &str,
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<bool> {
    // One entry per interpolation seen so far, holding its fragment
    // texts (duplicates kept: a repeated part must be counted twice).
    // Only fragments of at least 2 bytes can combine (rework 2, F2).
    // Grouped in a BTreeMap keyed by source (CAND-CANON03-NF-R1-F1):
    // the old Vec + `iter_mut().find` was O(sources) per fragment.
    let mut seen: BTreeMap<NodeId, Vec<&str>> = BTreeMap::new();
    for (source, fragment) in fragments {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1: charge the skipped
        // iteration BEFORE the 2-byte floor can skip it (same hole as
        // `contains_fragment` above: the second free iteration per
        // label). The scan charge below already pays the iteration
        // for fragments that reach it, and the grouping charge below
        // pays only for fragments that are grouped -- so only the
        // skipped iteration is charged here, one charge per iteration.
        if fragment.len() < 2 {
            charge_fragment_scan(budget, text.len().max(1))?;
            continue;
        }
        charge_fragment_scan(budget, text.len().saturating_add(fragment.len()))?;
        if !text.contains(fragment.as_str()) {
            continue;
        }
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: grouping is charged,
        // one unit per grouped fragment, before the fragment is
        // grouped -- the dedup below is one linear pass over the
        // grouped fragments, and its work is paid for here.
        charge_fragment_scan(budget, 1)?;
        seen.entry(*source).or_default().push(fragment.as_str());
    }
    // Per interpolation, count occurrences per distinct fragment text,
    // capped at that text's multiplicity among the interpolation's
    // parts (rework 2, F4): one part cannot count twice from one
    // occurrence, and a repeated part counts once per occurrence.
    for texts in seen.values() {
        let mut counted = 0usize;
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: multiplicity is counted
        // in one linear pass over the source's fragments
        // (`BTreeMap<&str, usize>` -- one insert per fragment, so no
        // quadratic dedup), and the map iterates in sorted fragment
        // order, so the counting order is a function of the input
        // alone. The old `Vec` + `contains` dedup was O(k^2) per
        // source and the `filter().count()` multiplicity recomputed
        // it per distinct text -- also O(k^2) -- neither charged.
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for &text_part in texts {
            *counts.entry(text_part).or_default() += 1;
        }
        for (part, multiplicity) in &counts {
            charge_fragment_scan(budget, text.len().saturating_add(part.len()))?;
            let occurrences = text.match_indices(part).count();
            counted += occurrences.min(*multiplicity);
            if counted >= 2 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Refuse when one interpolation contributes at least two counted
/// fragment matches ANYWHERE in the collected string heap, even split
/// across heap entries (R2-INF-CANON-03 rework 2, F3).
///
/// The per-text rule (`contains_fragment`) is bypassed by splitting the
/// join across two labels (`secret("hun"+x+"ter")` with `"xhunx"` and
/// `"xterx"`): each text holds one part, but the public heap holds both.
/// The heap is the exact set of strings the image stores, so counting
/// across it is the image-level rule the threat needs. Counting is the
/// same occurrence counting as `contains_chunked_fragments`, with one
/// narrower bound (rework 3, F-B): fragments shorter than 3 bytes
/// never count HERE, and a repeated part counts once per occurrence,
/// capped at its multiplicity among the interpolation's parts (F4).
/// Two-byte fragments are excluded from this per-image aggregation
/// (they stay counted in the per-text rule): a 2-byte substring
/// occurs in ordinary identifiers (`"on"` in `"version"`, `"of"`
/// in `"profile"`), so counting two of them anywhere in the heap
/// refuses unrelated modules -- the (b) over-broadness at image
/// scale. Three-byte fragments still aggregate, so the F3 split-leak
/// (`"hun"`/`"ter"` across two labels) stays closed; the price is
/// a known false-positive surface at 3 bytes (two unrelated heap
/// strings each holding a 3-byte part, e.g. `"grid:"`/`"json:v1"`
/// for `secret("id:"+x+":v1")`, still refuse), stated as the
/// false-positive policy in `docs/spec/layout.md` section 3.1. A
/// fragment occurring in many heap entries cannot count twice from
/// one part: the multiplicity cap bounds each distinct text's
/// contribution. Stored metadata prose is already refused at any
/// length by `reject_fragments_in_annotations` /
/// `reject_fragments_in_provenance` before this runs, so including
/// the prose heap entries here adds no new refusal there.
fn reject_chunked_fragments_across_heap(
    strings: &[String],
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<()> {
    // Group fragments by source interpolation (duplicates kept: a
    // repeated part must be counted twice). Only fragments of at least
    // 3 bytes can combine here (rework 3, F-B; the per-text rule
    // still counts 2-byte fragments). Grouped in a BTreeMap keyed by
    // source (CAND-CANON03-NF-R1-F1): the old Vec + `iter_mut().find`
    // was O(sources) per fragment, paid once for the whole heap.
    // Every heap scan is charged to the shared fragment-scan budget
    // ([`MAX_FRAGMENT_SCAN_BYTES`]), so the per-image pass is bounded
    // by the budget, not by parts x heap bytes. Each grouped fragment
    // also charges one unit before it is grouped
    // (CAND-R2-INF-CANON03-NF-R1-F1-R1-F1): without it the dedup below
    // ran entirely uncharged -- the heap scans are the only other
    // charge here, and with an empty heap they never run. Within one
    // source, multiplicity is counted in one linear pass
    // (`BTreeMap<&str, usize>`), iterating in sorted fragment order.
    // A fragment skipped by the 3-byte floor charges one unit before
    // it is skipped (CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1) -- the
    // same unit as the grouping charge -- so the floor bounds what a
    // fragment can combine, never what the pass can cost.
    let mut seen: BTreeMap<NodeId, Vec<&str>> = BTreeMap::new();
    for (source, fragment) in fragments {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1: charge the skipped
        // iteration BEFORE the 3-byte floor can skip it: the filter
        // runs before the grouping charge below, so below-floor
        // fragments were filtered out before any charge. One unit per
        // skipped fragment -- the same unit as the grouping charge
        // (there is no text in scope here; the iteration is one
        // length check).
        if fragment.len() < 3 {
            charge_fragment_scan(budget, 1)?;
            continue;
        }
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: grouping is charged,
        // one unit per grouped fragment, before the fragment is
        // grouped. The only other charge in this function sits inside
        // `for heap in strings` below, so with an empty heap no
        // charge was ever taken and the O(k^2) dedup ran free; this
        // charge makes a spent budget refuse before the grouping work.
        charge_fragment_scan(budget, 1)?;
        seen.entry(*source).or_default().push(fragment.as_str());
    }
    for texts in seen.values() {
        let mut counted = 0usize;
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: multiplicity is counted
        // in one linear pass over the source's fragments
        // (`BTreeMap<&str, usize>` -- one insert per fragment, so no
        // quadratic dedup), and the map iterates in sorted fragment
        // order, so the counting order is a function of the input
        // alone. The old `Vec` + `contains` dedup was O(k^2) per
        // source and the `filter().count()` multiplicity recomputed
        // it per distinct text -- also O(k^2) -- neither charged.
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for &text_part in texts {
            *counts.entry(text_part).or_default() += 1;
        }
        for (part, multiplicity) in &counts {
            let mut occurrences: usize = 0;
            for heap in strings {
                charge_fragment_scan(budget, heap.len().saturating_add(part.len()))?;
                occurrences += heap.match_indices(part).count();
            }
            counted += occurrences.min(*multiplicity);
            if counted >= 2 {
                return Err(Error::Encode("a secret fragment occurs in stored text"));
            }
        }
    }
    Ok(())
}

/// Whether `text` contains any promoted locator fragment, of any length.
///
/// Used ONLY for stored metadata prose (annotations, provenance,
/// deprecation notes): the veto there carries no length floor. A
/// fragment in prose breaks the canonical fixed point on re-encode --
/// the promoted fragment is a whole secret on the next pass, so the
/// prose is redacted (or the redaction refuses with "a secret occurs
/// inside the redaction marker", when the fragment sits inside the
/// marker) and the re-encoded image differs from, or fails against,
/// the stored one -- so `decode` refuses it as not canonical.
/// Concretely: with the floor applied to annotations, an image encodes
/// but its re-encode redacts the prose, and `decode` refuses the
/// re-encoded image as not canonical. The audit's recommended floor
/// for the annotation/provenance checks is therefore NOT applied here;
/// the floor's scope is structural text only. (R2-INF-CANON-03 rework
/// 1, M4: this justification is stated here, in-tree, and in the spec
/// -- `docs/spec/layout.md` section 3.1 -- rather than by reference
/// to an out-of-tree probe log.)
fn contains_fragment_any(
    text: &str,
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<bool> {
    // Charged like the label/heap passes (CAND-CANON03-NF-R1-F1): the
    // annotation/provenance scan is the same labels x fragments shape,
    // and leaving it out of the shared budget would leave the same
    // quadratic open through metadata prose.
    for (_, fragment) in fragments {
        if fragment.is_empty() {
            continue;
        }
        charge_fragment_scan(budget, text.len().saturating_add(fragment.len()))?;
        if text.contains(fragment.as_str()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuse a *redacted* annotation that still contains a locator fragment.
///
/// Fragments are not stored-metadata redaction targets: rewriting a one-byte
/// fragment would destroy the prose, and a decoded fragment is an ordinary
/// secret on the next pass, so a stored copy breaks the canonical fixed point.
/// No length floor here (R2-INF-CANON-03 (b) scope note -- see
/// `contains_fragment_any`).
fn reject_fragments_in_annotations(
    annotations: &[Annotation],
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<()> {
    for annotation in annotations {
        let hit = match &annotation.kind {
            AnnotationKind::Intent(text) => contains_fragment_any(text, fragments, budget)?,
            AnnotationKind::Constraint { source, .. } => {
                contains_fragment_any(source, fragments, budget)?
            }
            AnnotationKind::AiImmutable(_) => false,
        };
        if hit {
            return Err(Error::Encode("a secret fragment occurs in an annotation"));
        }
    }
    Ok(())
}

fn reject_fragments_in_provenance(
    provenance: Option<&Provenance>,
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<()> {
    let Some(provenance) = provenance else {
        return Ok(());
    };
    for text in [
        provenance.producer.as_deref(),
        provenance.model.as_deref(),
        provenance.tool.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if contains_fragment_any(text, fragments, budget)? {
            return Err(Error::Encode("a secret fragment occurs in provenance"));
        }
    }
    for entry in &provenance.entries {
        if contains_fragment_any(&entry.key, fragments, budget)? {
            return Err(Error::Encode("a secret fragment occurs in provenance"));
        }
        if let ProvValue::Text(text) = &entry.value {
            if contains_fragment_any(text, fragments, budget)? {
                return Err(Error::Encode("a secret fragment occurs in provenance"));
            }
        }
    }
    Ok(())
}

/// Refuse a whole secret stored as a public string-heap entry.
///
/// Runs on the collected heap (`prepare`, after `sort`/`dedup`), so it
/// covers every surface that lands in the heap -- labels, `Str` values,
/// annotation prose and provenance -- without enumerating them a second
/// time (an enumeration would rot: the next heap contributor would need a
/// matching arm here, and `Inode::strings` is the one that decides).
/// Annotation prose and provenance are already redacted above, so they
/// cannot equal a whole secret; a hit is therefore a label or a `Str`
/// value.
///
/// Whole-secret EQUALITY, not substring: the audit's recommended fix, and
/// the only scope that does not reintroduce the R2-INF-CANON-03
/// over-broadness class (a 1-byte whole secret would veto every label
/// containing that byte). Interpolated-secret substrings stay covered by
/// the fragment refusal (`reject_fragments_in_labels`); a label that
/// merely contains a whole secret as a substring still encodes (pinned
/// by `control_label_containing_a_secret_as_a_substring_encodes` in
/// `tests/r2_inf_canon_02_tests.rs`).
///
/// Empty secrets are skipped by the caller when it builds the set: the
/// empty string is a legal heap entry (an empty annotation, an empty
/// field name) and must not veto the encode.
/// The error names the surface class only -- never the secret or the
/// label bytes (error messages must not become a leak channel).
///
/// The secret set is built once by the caller from borrowed `&str`
/// slices (`std::str::from_utf8(secret.expose()).ok()`): no secret bytes
/// are copied (INF-08 -- the lossy `String` copy this replaced kept a
/// second copy of every stored secret on the heap), and a non-UTF-8
/// secret never matches a `String` label, because no `String` can hold
/// its bytes. Cost is one hash per heap string against the prebuilt set,
/// so no separate budget.
fn reject_secrets_in_labels(strings: &[String], secret_set: &HashSet<&str>) -> Result<()> {
    if secret_set.is_empty() {
        return Ok(());
    }
    if strings
        .iter()
        .any(|text| secret_set.contains(text.as_str()))
    {
        return Err(Error::Encode("a whole secret is used as a stored label"));
    }
    Ok(())
}

/// Structural and expression text is stored verbatim, so a fragment in one
/// would sit in the public string heap; refuse it instead of publishing it.
///
/// Runs on the *canonical* node set, so a label on a dropped node cannot refuse
/// an encode. Covers every textual surface `Inode::strings` interns (and the
/// strings of annotation expression subtrees, which are metadata here).
/// The `fragments` it receives are already filtered to the canonical node
/// set by `prepare` (R2-INF-CANON-03 (a)), and `contains_fragment`
/// applies the `MIN_FRAGMENT_LEN` floor (R2-INF-CANON-03 (b)) -- except
/// for a `SchemaField` deprecation note, which is stored metadata prose
/// and is checked with `contains_fragment_any` (no floor), like the
/// annotation and provenance checks.
/// Fallible `any`: true when any text in `texts` contains a fragment.
///
/// The `Iterator::any` form cannot carry the budget refusal out of its
/// closure, so the label scan loops through this helper instead.
fn any_text_contains_fragment<'a>(
    texts: impl Iterator<Item = &'a str>,
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<bool> {
    for text in texts {
        if contains_fragment(text, fragments, budget)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn reject_fragments_in_labels(
    nodes: &[Inode],
    bindings: &[(String, NodeId)],
    annotations: &[Annotation],
    fragments: &[(NodeId, String)],
    budget: &std::cell::Cell<usize>,
) -> Result<()> {
    let mut hit = any_text_contains_fragment(
        bindings.iter().map(|(name, _)| name.as_str()),
        fragments,
        budget,
    )?;
    for node in nodes {
        if hit {
            break;
        }
        hit = match node {
            Inode::Table { fields } | Inode::SchemaTable { fields, .. } => {
                any_text_contains_fragment(
                    fields.iter().map(|(name, _)| name.as_str()),
                    fragments,
                    budget,
                )?
            }
            Inode::Env { name, .. } => contains_fragment(name, fragments, budget)?,
            Inode::Quantity {
                unit: UnitTag::Named(name),
                ..
            } => contains_fragment(name, fragments, budget)?,
            Inode::Blob { media_type, .. } => contains_fragment(media_type, fragments, budget)?,
            // R2-INF-CANON-03 rework 1, H1: a `Str` value is stored
            // verbatim in the public string heap exactly like an `Ident`,
            // so it is fragment-checked exactly like one. Before this
            // arm a `Str` fell into `_ => false` below and its fragment
            // was never checked (only a `Str` inside an annotation
            // constraint expression was -- see the subtree walk below).
            Inode::Str(text) | Inode::Ident(text) => contains_fragment(text, fragments, budget)?,
            Inode::Constrained { constraint, .. } => match constraint {
                Constraint::Enum(members) => any_text_contains_fragment(
                    members.iter().map(String::as_str),
                    fragments,
                    budget,
                )?,
                Constraint::Pattern(text) | Constraint::Custom(text) => {
                    contains_fragment(text, fragments, budget)?
                }
                Constraint::MinMax { .. } | Constraint::Odd => false,
            },
            Inode::Patch(op) => match op {
                PatchOp::Set { path, .. } | PatchOp::Remove { path } => {
                    contains_fragment(path, fragments, budget)?
                }
                PatchOp::Rename { from, to } => {
                    contains_fragment(from, fragments, budget)?
                        || contains_fragment(to, fragments, budget)?
                }
            },
            Inode::SchemaField(spec) => {
                let enum_hit = match &spec.typ {
                    TypeSpec::Enum(items) => any_text_contains_fragment(
                        items.iter().map(String::as_str),
                        fragments,
                        budget,
                    )?,
                    _ => false,
                };
                enum_hit
                    || match spec.deprecated.as_deref() {
                        Some(text) => contains_fragment_any(text, fragments, budget)?,
                        None => false,
                    }
            }
            Inode::Interpolate { parts } => any_text_contains_fragment(
                parts.iter().filter_map(|part| match part {
                    InterpPart::Literal(text) => Some(text.as_str()),
                    InterpPart::Expr(_) => None,
                }),
                fragments,
                budget,
            )?,
            // R2-INF-CANON-03 rework 2, F6: NO catch-all here. Every
            // stringless variant is listed explicitly, so adding an
            // `Inode` variant that owns a string fails to compile until
            // its arm is added -- the catch-all `_ => false` is how the
            // H1 `Str` arm was missed (a variant interned by
            // `Inode::strings` would silently escape the veto). The list
            // must match `Inode::strings` (src/ir.rs): the variants
            // that own no string there are exactly these, plus
            // `Quantity` (its unit name is checked by the Named arm
            // above; any other unit carries no string).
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
            | Inode::ContentAddressed { .. } => false,
        };
    }
    // A constraint expression subtree is metadata: its strings are stored too.
    // The expression ids come from the *remapped* annotations, so they index the
    // canonical `nodes`; using the original arena ids here read unrelated nodes
    // and silently missed the fragment.
    if !hit {
        let mut stack: Vec<NodeId> = annotations
            .iter()
            .filter_map(|annotation| match &annotation.kind {
                AnnotationKind::Constraint { expr, .. } => Some(*expr),
                _ => None,
            })
            .collect();
        let mut visited = vec![false; nodes.len()];
        while let Some(id) = stack.pop() {
            if id.index() >= nodes.len() || visited[id.index()] {
                continue;
            }
            visited[id.index()] = true;
            match &nodes[id.index()] {
                Inode::Str(text) | Inode::Ident(text) => {
                    if contains_fragment(text, fragments, budget)? {
                        hit = true;
                        break;
                    }
                }
                Inode::Interpolate { parts } => {
                    hit = any_text_contains_fragment(
                        parts.iter().filter_map(|part| match part {
                            InterpPart::Literal(text) => Some(text.as_str()),
                            InterpPart::Expr(_) => None,
                        }),
                        fragments,
                        budget,
                    )?;
                    if hit {
                        break;
                    }
                }
                _ => {}
            }
            stack.extend(nodes[id.index()].children());
        }
    }
    if hit {
        return Err(Error::Encode("a secret fragment occurs in stored text"));
    }
    Ok(())
}

/// Move secret-only string literals into the secret heap (see step 1b above).
///
/// Returns the rewritten nodes and the interpolation fragments that were
/// promoted, each tagged with the node id of the `Interpolate` it came
/// from: those are secret material for exports, but they must not appear in
/// stored metadata (see `reject_fragments_in_metadata`). `prepare` keeps
/// only the fragments whose source node survives canonical numbering
/// (R2-INF-CANON-03 (a)): a fragment from a dropped interpolation is
/// stored nowhere, so it cannot veto the encode.
/// What [`promote_secret_locators`] returns: the rewritten nodes and the
/// promoted interpolation fragments, each tagged with the node id of the
/// `Interpolate` it came from.
type PromotedLocators = (Vec<Inode>, Vec<(NodeId, String)>);

fn promote_secret_locators(
    mut nodes: Vec<Inode>,
    module: &InfinityModule,
) -> Result<PromotedLocators> {
    if nodes.is_empty() {
        return Ok((nodes, Vec::new()));
    }
    let count = nodes.len();
    // Public nodes are the ones a root reaches without passing through a secret.
    // A secret node is a barrier: what it references is locator material (the
    // fallback of an env lookup, an interpolated literal), not public data.
    let public = reachable(&nodes, module.roots(), count);
    // Reachability from the module root alone. A binding is a name, not a
    // publication of locator material: `let pw = "..."` plus `secret(pw)` makes
    // the literal appear public only through the binding, and leaving it there
    // would store the secret's bytes in the public string heap.
    let public_from_root = reachable(&nodes, module.root(), count);

    // Every node a `SecretRef` locator reaches is locator material: a `Str`
    // literal, an `Interpolate`, and everything inside a `Binary`/`Unary`/...
    // expression that builds the locator. Resolving only the endpoint missed
    // `secret(pw + "-canary-${name}")`, whose `Str` and interpolation are
    // children of a `Binary`. One shared visited set keeps the walk linear when
    // many refs share a chain.
    let mut locator_material = vec![false; count];
    let mut visited = vec![false; count];
    let mut stack: Vec<NodeId> = nodes
        .iter()
        .filter_map(|node| match node {
            Inode::SecretRef { locator } => Some(*locator),
            _ => None,
        })
        .collect();
    while let Some(id) = stack.pop() {
        if id.index() >= count || visited[id.index()] {
            continue;
        }
        visited[id.index()] = true;
        locator_material[id.index()] = true;
        stack.extend(nodes[id.index()].children());
    }

    let mut referenced = vec![false; count];
    for node in &nodes {
        for child in node.children() {
            if let Some(slot) = referenced.get_mut(child.index()) {
                *slot = true;
            }
        }
    }
    for (index, node) in nodes.iter_mut().enumerate() {
        if !referenced[index] {
            continue;
        }
        // A locator literal counts as public only when the module root itself
        // reaches it (a shared literal), never merely because a binding names it.
        let is_public = public[index] && !(locator_material[index] && !public_from_root[index]);
        if is_public {
            continue;
        }
        match node {
            // An `Ident` in a locator is the secret's text, not a symbol: it
            // lands in the public string heap exactly like a `Str`.
            Inode::Str(text) | Inode::Ident(text) => {
                // Only promote when the literal is reachable solely through
                // secrets; promotion moves its bytes from the public string heap
                // into the secret heap, so a shared or public string is never
                // moved.
                *node = Inode::Secret(crate::ir::SecretBytes::from(text.clone()));
            }
            _ => {}
        }
    }

    // An interpolated locator (`secret("prefix-${name}")`) keeps its literal
    // parts in the public string heap. Move each part into a `Secret` node and
    // reference it from the interpolation, so those bytes leave the public heap
    // exactly as a plain locator's do.
    let mut rewrites: Vec<(usize, Vec<(usize, String)>)> = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        if !locator_material[index] || public_from_root[index] {
            continue;
        }
        // R2-INF-CANON-03 rework 2, F1 (CAND-CANON03-RW1-B1): fragment
        // rewrites are built ONLY for `Inode::Interpolate` -- a `Binary`
        // / `Unary` (or any other expression) locator operand is promoted
        // to a whole `Secret` node above and is NOT a fragment source, so
        // its text is never fragment-checked and a structural text may
        // carry the operands' joined literal at any length. The code fix
        // (make those operands fragment sources) changes the accepted
        // set and is filed as CAND-CANON03-RW1-B1, not implemented here;
        // this marker is the in-tree record of that deliberate gap.
        if let Inode::Interpolate { parts } = node {
            let literals: Vec<(usize, String)> = parts
                .iter()
                .enumerate()
                .filter_map(|(part, value)| match value {
                    InterpPart::Literal(text) => Some((part, text.clone())),
                    InterpPart::Expr(_) => None,
                })
                .collect();
            if !literals.is_empty() {
                rewrites.push((index, literals));
            }
        }
    }
    let mut fragments: Vec<(NodeId, String)> = Vec::new();
    for (index, literals) in rewrites {
        // The fragment list (and the `Secret` node appended per part
        // below) is capped (CAND-CANON03-NF-R1-F1): refuse before
        // pushing this interpolation's parts plus its skeleton, so a
        // caller-built module cannot grow either without bound.
        check_fragment_count(fragments.len() + literals.len() + 1)?;
        // R2-INF-CANON-03 rework 3, F-A: the ordered concatenation
        // of this interpolation's literal parts is a SYNTHETIC
        // FRAGMENT (same source id), so a text holding the whole
        // literal sequence refuses even when every part is below
        // the floor (`secret("a"+x+"bcd")` has value exactly
        // `"abcd"`). The skeleton is checked like any other
        // fragment, with the existing floors: the 4-byte floor in
        // the single-fragment check, and the 2-byte floor in the
        // chunk rule -- so a 2-3 byte skeleton refuses through the
        // chunk rule (it counts alongside a part it contains),
        // while `secret("sk-"+x+"-"+y)` yields `"sk--"`, which
        // `"risk-assessment"` does not contain. It is NOT
        // promoted to a `Secret` node (the parts already are); it
        // is a veto-only entry, and it flows to both the per-text
        // and the per-image passes through the shared fragments
        // list. Skipped when it duplicates a single part (a
        // one-part interpolation, or empty companions) so it cannot
        // inflate that part's multiplicity, and when shorter than
        // 2 bytes (it could never count anywhere then).
        let skeleton: String = literals.iter().map(|(_, text)| text.as_str()).collect();
        let skeleton_is_a_part = literals.iter().any(|(_, text)| *text == skeleton);
        for (part, text) in literals {
            let id = NodeId(nodes.len() as u32);
            fragments.push((NodeId(index as u32), text.clone()));
            nodes.push(Inode::Secret(crate::ir::SecretBytes::from(text)));
            if let Inode::Interpolate { parts } = &mut nodes[index] {
                parts[part] = InterpPart::Expr(id);
            }
        }
        if skeleton.len() >= 2 && !skeleton_is_a_part {
            fragments.push((NodeId(index as u32), skeleton));
        }
    }
    Ok((nodes, fragments))
}

/// Nodes reachable from `roots` without passing through a secret.
fn reachable(nodes: &[Inode], roots: impl IntoIterator<Item = NodeId>, count: usize) -> Vec<bool> {
    let mut public = vec![false; count];
    let mut queue: std::collections::VecDeque<NodeId> = roots
        .into_iter()
        .filter(|id| !id.is_none() && id.index() < count)
        .collect();
    while let Some(id) = queue.pop_front() {
        if public[id.index()] {
            continue;
        }
        public[id.index()] = true;
        if nodes[id.index()].is_secret() {
            continue;
        }
        for child in nodes[id.index()].children() {
            if child.index() < count && !public[child.index()] {
                queue.push_back(child);
            }
        }
    }
    public
}

/// Rewrite every node reference in `node` through `remap`.
///
/// `remap` is indexed by the old node id and holds `NodeId::NONE` for nodes that
/// are not part of the destination arena; a reference to one of those fails with
/// [`Error::EncodeDangling`]. The match is exhaustive over [`Inode`], so a new
/// child-bearing variant cannot be forgotten by a caller that projects a module
/// into a smaller arena.
///
/// Canonicalization uses this internally; it is public because building a
/// sub-arena (a subgraph, a pruned view) is a legitimate consumer operation and
/// duplicating this match outside the codec is how dangling references happen.
pub fn remap_node(node: &Inode, remap: &[NodeId]) -> Result<Inode> {
    let map = |id: NodeId| -> Result<NodeId> {
        remap
            .get(id.index())
            .copied()
            .filter(|mapped| !mapped.is_none())
            .ok_or(Error::EncodeDangling(id.0))
    };
    let opt = |id: Option<NodeId>| -> Result<Option<NodeId>> {
        match id {
            Some(id) => Ok(Some(map(id)?)),
            None => Ok(None),
        }
    };
    let out = match node {
        Inode::Quantity { value, unit } => Inode::Quantity {
            value: map(*value)?,
            unit: unit.clone(),
        },
        Inode::Array { elements } => Inode::Array {
            elements: elements.iter().map(|id| map(*id)).collect::<Result<_>>()?,
        },
        Inode::Table { fields } => Inode::Table {
            fields: fields
                .iter()
                .map(|(name, id)| Ok((name.clone(), map(*id)?)))
                .collect::<Result<_>>()?,
        },
        Inode::SecretRef { locator } => Inode::SecretRef {
            locator: map(*locator)?,
        },
        Inode::Ref(id) => Inode::Ref(map(*id)?),
        Inode::Env { name, default } => Inode::Env {
            name: name.clone(),
            default: opt(*default)?,
        },
        Inode::Interpolate { parts } => Inode::Interpolate {
            parts: parts
                .iter()
                .map(|part| match part {
                    InterpPart::Literal(text) => Ok(InterpPart::Literal(text.clone())),
                    InterpPart::Expr(id) => Ok(InterpPart::Expr(map(*id)?)),
                })
                .collect::<Result<_>>()?,
        },
        Inode::Binary { op, lhs, rhs } => Inode::Binary {
            op: *op,
            lhs: map(*lhs)?,
            rhs: map(*rhs)?,
        },
        Inode::Unary { op, expr } => Inode::Unary {
            op: *op,
            expr: map(*expr)?,
        },
        Inode::Constrained { target, constraint } => Inode::Constrained {
            target: map(*target)?,
            constraint: constraint.clone(),
        },
        Inode::Patch(op) => Inode::Patch(match op {
            PatchOp::Set { path, value } => PatchOp::Set {
                path: path.clone(),
                value: map(*value)?,
            },
            PatchOp::Remove { path } => PatchOp::Remove { path: path.clone() },
            PatchOp::Rename { from, to } => PatchOp::Rename {
                from: from.clone(),
                to: to.clone(),
            },
        }),
        Inode::SchemaField(spec) => Inode::SchemaField(SchemaFieldSpec {
            typ: spec.typ.clone(),
            min: opt(spec.min)?,
            max: opt(spec.max)?,
            min_len: opt(spec.min_len)?,
            max_len: opt(spec.max_len)?,
            pattern: opt(spec.pattern)?,
            default: opt(spec.default)?,
            deprecated: spec.deprecated.clone(),
        }),
        Inode::SchemaTable { fields, closed } => Inode::SchemaTable {
            fields: fields
                .iter()
                .map(|(name, id)| Ok((name.clone(), map(*id)?)))
                .collect::<Result<_>>()?,
            closed: *closed,
        },
        Inode::SchemaArray { element } => Inode::SchemaArray {
            element: map(*element)?,
        },
        Inode::Semantic { tag, inner } => Inode::Semantic {
            tag: *tag,
            inner: map(*inner)?,
        },
        Inode::ContentAddressed { media_type, data } => Inode::ContentAddressed {
            media_type: map(*media_type)?,
            data: map(*data)?,
        },
        // Leaf variants: no node references. Listed explicitly so a new
        // child-bearing variant fails to compile instead of being cloned with
        // its old ids.
        Inode::Null
        | Inode::Bool(_)
        | Inode::Int(_)
        | Inode::Float(_)
        | Inode::Str(_)
        | Inode::DurationMs(_)
        | Inode::Secret(_)
        | Inode::Ident(_)
        | Inode::Blob { .. } => node.clone(),
    };
    Ok(out)
}

/// Rewrite every node reference in place, consuming no clones.
///
/// Mirrors [`remap_node`], which returns a new node. Canonicalization uses this
/// form when it already owns the node; the bytes it produces are identical.
fn remap_node_in_place(node: &mut Inode, remap: &[NodeId]) -> Result<()> {
    fn map(id: &mut NodeId, remap: &[NodeId]) -> Result<()> {
        let mapped = remap
            .get(id.index())
            .copied()
            .filter(|mapped| !mapped.is_none())
            .ok_or(Error::EncodeDangling(id.0))?;
        *id = mapped;
        Ok(())
    }
    fn opt(id: &mut Option<NodeId>, remap: &[NodeId]) -> Result<()> {
        if let Some(id) = id {
            map(id, remap)?;
        }
        Ok(())
    }
    match node {
        Inode::Quantity { value, .. } => map(value, remap)?,
        Inode::Array { elements } => {
            for id in elements {
                map(id, remap)?;
            }
        }
        Inode::Table { fields } => {
            for (_, id) in fields {
                map(id, remap)?;
            }
        }
        Inode::SecretRef { locator } => map(locator, remap)?,
        Inode::Ref(id) => map(id, remap)?,
        Inode::Env { default, .. } => opt(default, remap)?,
        Inode::Interpolate { parts } => {
            for part in parts {
                if let InterpPart::Expr(id) = part {
                    map(id, remap)?;
                }
            }
        }
        Inode::Binary { lhs, rhs, .. } => {
            map(lhs, remap)?;
            map(rhs, remap)?;
        }
        Inode::Unary { expr, .. } => map(expr, remap)?,
        Inode::Constrained { target, .. } => map(target, remap)?,
        Inode::Patch(PatchOp::Set { value, .. }) => map(value, remap)?,
        Inode::SchemaField(spec) => {
            opt(&mut spec.min, remap)?;
            opt(&mut spec.max, remap)?;
            opt(&mut spec.min_len, remap)?;
            opt(&mut spec.max_len, remap)?;
            opt(&mut spec.pattern, remap)?;
            opt(&mut spec.default, remap)?;
        }
        Inode::SchemaTable { fields, .. } => {
            for (_, id) in fields {
                map(id, remap)?;
            }
        }
        Inode::SchemaArray { element } => map(element, remap)?,
        Inode::Semantic { inner, .. } => map(inner, remap)?,
        Inode::ContentAddressed { media_type, data } => {
            map(media_type, remap)?;
            map(data, remap)?;
        }
        // Leaf variants and the path-only patch ops: no node references.
        // Listed explicitly so a new child-bearing variant fails to compile.
        Inode::Null
        | Inode::Bool(_)
        | Inode::Int(_)
        | Inode::Float(_)
        | Inode::Str(_)
        | Inode::DurationMs(_)
        | Inode::Secret(_)
        | Inode::Ident(_)
        | Inode::Blob { .. }
        | Inode::Patch(PatchOp::Remove { .. } | PatchOp::Rename { .. }) => {}
    }
    Ok(())
}

/// Total bytes of ordering keys one module may hold.
///
/// Every annotation subject and constraint expression needs a key, and a key is
/// a render of its subtree — exact up to 1 MiB, a digest beyond it
/// (INF-10). The per-key ceiling bounds one key; this bound covers all of
/// them, so a module with tens of thousands of large subjects is refused
/// (`infinity/limit`) instead of driving peak memory to the sum.
pub(crate) const MAX_ANNOTATION_KEY_BYTES: usize = 64 << 20;

/// Maximum annotation-edge depth one ordering pass will follow
/// (rework 6 finding #1, CRITICAL; rework 8 finding #1).
///
/// `annotation_signature` follows one frame per constraint-expression
/// edge. The cap is 128 -- not `Limits::default().max_depth` (4096),
/// which would let one ordering pass do unbounded work -- and the
/// validator enforces the same cap
/// (`validate::check_annotation_depth`), so decode and encode refuse
/// the same shapes. A chain of 128 edges is allowed; the 129th refuses
/// with `Error::Limit { kind: "annotation depth", limit: 128 }`.
///
/// The cap is a WORK bound, not a stack bound, and the old rationale
/// for it was shape-specific and wrong: it claimed "128 x ~3 KiB is
/// ~384 KiB worst case", measured on pure chains, but interleaved
/// chains (a content edge between every two annotation edges) cost
/// ~13 KiB of frame per level and aborted a 1 MiB stack at the cap
/// (rework 8 finding #1: interleaved 80/96/128 abort). The signature
/// and digest evaluation is now an explicit frame stack
/// (`run_sig_digest_machine`), so the native stack stays flat at any
/// depth and 128 is safe for every shape; the number stays because it
/// is the agreed encoder/validator boundary, pinned by tests on both
/// sides.
pub(crate) const MAX_ANNOTATION_SIGNATURE_DEPTH: usize = 128;

/// Cumulative work budget for one annotation-ordering pass
/// (R2-INF-CANON-01 re-review #1 HIGH).
///
/// The per-key ceiling (`MAX_ANNOTATION_KEY_BYTES`) bounds the keys a
/// pass *keeps*; it does not bound the work a pass *does*. A module with
/// N tied subjects sharing one large secret (or one large subtree) made
/// every subject re-hash the shared bytes -- N x shared bytes of Blake3
/// -- while charging only the ~72-byte framed key each. This budget
/// charges every subtree node walked and every secret/payload byte
/// hashed, plus each ABORTED render attempt up to the 1 MiB render
/// budget -- and fails closed with `infinity/limit` ("annotation key
/// work") when a pass spends more than 80 MiB of it. Successful renders
/// are charged here when they are computed for an annotation signature
/// (rework 5 finding #3): the framed expression render is transient --
/// hashed into the subtree-annotation digest and dropped, or copied
/// into the tie key while the render work itself is never counted as a
/// kept key -- so `annotation_signature` charges `rendered.len()` to
/// this budget after `content_key_framed` succeeds. A successful render
/// whose bytes ARE the kept key (a subject's own primary key) stays
/// uncharged: those bytes are already capped by
/// `MAX_ANNOTATION_KEY_BYTES`, so charging them again would double-bill
/// them; and an aborted attempt is charged only up to the render
/// budget, because the single giant push that trips the budget is never
/// copied into the buffer (rework 3 finding #4). The budget is a fixed
/// per-pass constant, not derived from `Limits`: `encode_with_limits`
/// carries caller limits for the image-shape ceilings, but this work
/// budget is calibrated, not derived -- a derivation would only re-pick
/// the constant.
///
/// The 80 MiB value is calibrated, not inherited (rework 4 finding #3,
/// MEDIUM): 64 MiB refused legitimate modules inside `Limits` -- a
/// single 64 MiB string with one annotation costs ~65 MiB of real work
/// (1 MiB aborted render + 1 + 64 MiB digest walk) and two tied subjects
/// sharing one 16 MiB string cost ~71 MiB pre-fix -- while the pinned
/// N x shared-bytes attack shape (40 tied subjects sharing one 2 MiB
/// string, re-review #1) costs ~88 MiB with the bounded pass memo. The
/// feasible window is therefore [~71 MiB, ~88 MiB); 80 MiB sits inside
/// it, covering every reviewer-pinned legitimate shape with headroom
/// while the attack shape still refuses. Deriving the budget from
/// `Limits::default().max_working_bytes` (512 MiB) was evaluated and
/// rejected: 512 MiB lets the 40-subject attack shape (84-88 MiB)
/// through, gutting the protection the budget exists for. The boundary
/// test pins the measured consequence of this value; if it ever moves,
/// the test must be re-measured, never silently weakened.
pub(crate) const MAX_KEY_WORK_BYTES: usize = 80 << 20;

/// Cap on each pass digest memo (`KeyWork::secret_digests`,
/// `KeyWork::subtree_digests` and
/// `KeyWork::subtree_annotation_digests`), in stored digest bytes:
/// 1 MiB of digests is 32,768 entries. A walk shares its nodes with
/// later walks while the memo holds less than this; past the cap the
/// insert is skipped, so the memo stays bounded (the transient rework 3
/// finding #7a was fixing -- one entry per node per mode, ~200 MB for a
/// 4M-node subject) and a later walk re-walks the un-memoised nodes,
/// charged to the work budget (rework 4 finding #3, MEDIUM). The
/// secret-digest memo was the exception (rework 6 finding #6, LOW):
/// it inserted unconditionally, so a tied subject with up to
/// `max_secrets` zero-length secrets filled ~50-70 MB -- an empty
/// secret charges 0 bytes, so the work budget never tripped. The
/// digest is still computed and used past the cap, just not memoised.
/// Each entry is one 32-byte digest plus the map overhead, so the cap
/// bounds the memo near 1 MiB of digests.
pub(crate) const MAX_PASS_DIGEST_MEMO_BYTES: usize = 1 << 20;

/// `MAX_PASS_DIGEST_MEMO_BYTES` in entries: one digest is 32 bytes.
const MAX_PASS_DIGEST_MEMO_ENTRIES: usize = MAX_PASS_DIGEST_MEMO_BYTES / 32;

/// Shared state for one annotation-ordering pass (`canonical_order`).
///
/// The framed secret digests, the subtree digests and the
/// subtree-annotation digests are memoised for the duration of the
/// pass, not per render: two tied subjects sharing one secret node (or
/// one subtree) hash it once per pass, not once per subject -- while
/// the pass memo holds less than `MAX_PASS_DIGEST_MEMO_BYTES` of
/// digests. Past that cap a later walk re-walks the un-memoised nodes
/// instead of reusing them, and every re-walk is charged to the work
/// budget (rework 4 finding #3: the bounded cross-walk memo restores
/// the sharing rework 3 finding #7a removed, with the transient capped
/// instead of unbounded). `spent` is the cumulative work counter
/// charged by `KeyWork::charge`.
struct KeyWork {
    /// `blake3(secret)` per secret node id, framed renders only.
    secret_digests: HashMap<NodeId, [u8; 32]>,
    /// Subtree digests per `(root, framed)`: the framed and unframed
    /// digests of one node differ, so the mode is part of the key.
    subtree_digests: HashMap<(NodeId, bool), [u8; 32]>,
    /// Subtree-annotation digests per node: the digest of a node's
    /// subtree covers every node's own canonicalized annotation parts
    /// (rework 4 finding #1). The parts are mode-independent -- a
    /// constraint's expression is always rendered framed -- so no mode
    /// is part of the key.
    subtree_annotation_digests: HashMap<NodeId, [u8; 32]>,
    /// Framed content keys of referring nodes, memoised for the pass
    /// (rework 12 finding F1, HIGH): the incoming-annotation-reference
    /// digest identifies a referrer by its framed (injective) key, and
    /// a referrer with a ~1 MiB key referenced a hundred times must be
    /// rendered once, not a hundred times. Bounded like the retained
    /// keys (`MAX_ANNOTATION_KEY_BYTES`): past the cap a key is
    /// rendered fresh (and charged) on each use instead of stored.
    framed_keys: HashMap<NodeId, String>,
    /// Bytes held by `framed_keys`.
    framed_keys_bytes: usize,
    /// Work charged so far in this pass, in bytes (see
    /// `MAX_KEY_WORK_BYTES`).
    spent: usize,
}

impl KeyWork {
    fn new() -> Self {
        Self {
            secret_digests: HashMap::new(),
            subtree_digests: HashMap::new(),
            subtree_annotation_digests: HashMap::new(),
            framed_keys: HashMap::new(),
            framed_keys_bytes: 0,
            spent: 0,
        }
    }

    /// Charge `amount` bytes of key work to this pass, failing closed
    /// with `infinity/limit` when the pass budget is spent.
    fn charge(&mut self, amount: usize) -> Result<()> {
        self.spent = self.spent.saturating_add(amount);
        if self.spent > MAX_KEY_WORK_BYTES {
            return Err(Error::Limit {
                kind: "annotation key work",
                limit: MAX_KEY_WORK_BYTES as u64,
            });
        }
        Ok(())
    }

    /// A node's framed (injective) content key, memoised for the pass
    /// (rework 12 finding F1, HIGH).
    ///
    /// The render is real work: a successful exact render is uncharged
    /// by the renderer itself (it is a kept key, counted by
    /// `MAX_ANNOTATION_KEY_BYTES`), so its bytes are charged here,
    /// once, when first computed. A subtree past the 1 MiB render
    /// budget takes the digest path, whose walk the subtree digest
    /// already charged; the 65-byte key charge beside it is
    /// negligible. Past the memo cap the key is rendered fresh (and
    /// charged) on each use instead of stored, so the memo stays
    /// bounded and the budget still accounts for the work.
    fn framed_key(&mut self, nodes: &[crate::ir::Inode], id: NodeId) -> Result<String> {
        if let Some(key) = self.framed_keys.get(&id) {
            return Ok(key.clone());
        }
        let key = content_key_framed(nodes, id, self)?;
        self.charge(key.len())?;
        if self.framed_keys_bytes.saturating_add(key.len()) <= MAX_ANNOTATION_KEY_BYTES {
            self.framed_keys_bytes = self.framed_keys_bytes.saturating_add(key.len());
            self.framed_keys.insert(id, key.clone());
        }
        Ok(key)
    }
}

/// Render a subject's content key once and remember its position.
///
/// Keys are kept in one `Vec` and referenced by index, so a subject annotated
/// many times shares one allocation instead of one per annotation.
fn key_index(
    nodes: &[crate::ir::Inode],
    id: NodeId,
    keys: &mut Vec<String>,
    index: &mut HashMap<NodeId, usize>,
    total: &mut usize,
    work: &mut KeyWork,
) -> Result<usize> {
    if let Some(found) = index.get(&id) {
        return Ok(*found);
    }
    let key = content_key(nodes, id, work)?;
    *total = total.saturating_add(key.len());
    if *total > MAX_ANNOTATION_KEY_BYTES {
        return Err(Error::Limit {
            kind: "annotation key bytes",
            limit: MAX_ANNOTATION_KEY_BYTES as u64,
        });
    }
    let position = keys.len();
    keys.push(key);
    index.insert(id, position);
    Ok(position)
}

/// A content-defined key for a subtree, independent of arena ids.
///
/// Used only to order the annotation roots: an annotation subject can be a node
/// that nothing else reaches, so numbering it in stored order would let the order
/// of `annotate` calls leak into the image. The render walks children in their
/// (already canonical) order and writes every non-reference payload; references
/// are followed, never printed as ids. Secrets contribute a fixed marker, never
/// their bytes.
///
/// The key is the exact render while it fits in [`KEY_BYTES`] (1 MiB) — so
/// every module the old key accepted keeps its bytes — and a Blake3 digest
/// of the same content past it (INF-10). The old key refused a subtree
/// past the byte budget or deeper than 256, although the wire allows
/// strings to 64 MiB and depth to 4096: a legal module could not be
/// encoded at all once it was annotated. A digest bounds the key without
/// bounding the module, and the key keeps its injectivity (up to a Blake3
/// collision, the same assumption the format already makes for content
/// addressing).
///
/// There is no depth cap on the key any more. On the default path,
/// depth is bounded upstream by `prepare()`, which validates the
/// module at `Limits::default().max_depth` (4096, INF-09) before the
/// order is derived, so on that path the key never sees a deeper
/// subtree -- but under `prepare_with_limits` the ceiling is the
/// caller's `max_depth` (R2-INF-ENC-02), so the key does see deeper
/// subtrees there: a 70,000-deep annotated `Unary` chain encodes
/// under `max_depth: 100,000` (rows 1499, 1500). A deeper subject is
/// still refused by the separate shape-dependent render-stack valve
/// (`MAX_RENDER_STACK`, `render_key_exact`): an annotated
/// single-element `Array` chain trips it past about 32,768 levels
/// however high the caller's `max_depth` is. The render is
/// iterative (an explicit action stack, `render_key_exact`), because a
/// recursive render aborted the process with a stack overflow in debug
/// on chains deeper than ~150 (INF-15) and a legal 4096-deep chain must
/// render without touching the call stack. Making the render iterative
/// also removes INF-15's abort mechanism; INF-15 stays open in the
/// registry until its own worker verifies and closes it.
///
/// The digest is a tree hash (`subtree_digest`), not a hash of the flat
/// render: the flat render of a shared subtree can be exponential in
/// its depth (a doubling DAG of 60 nodes renders ~2^60 bytes), so
/// hashing the flat render would hang where the old key refused fast.
/// The tree hash memoises by node id in the pass cache (`KeyWork`) -- a
/// shared subtree is hashed once per ordering pass while its digests
/// fit in the pass memo (`MAX_PASS_DIGEST_MEMO_BYTES` of stored
/// digests; past the cap a later walk re-walks the un-memoised nodes,
/// charged to the pass work budget) -- and therefore costs O(subtree
/// nodes + payload bytes) per pass, charged to the pass work budget. It mirrors
/// the render's distinctions exactly (same payload, same framed-only
/// parts; an unframed render folds every secret to one constant, a
/// framed render carries each secret's Blake3 digest at its position
/// — R2-INF-CANON-01), so a subtree's digest and its exact render
/// agree on what counts as different content.
///
/// The hashed form sorts before every exact render (it starts with a
/// NUL byte, which no render's first byte can be), and the 64 MiB total
/// (`MAX_ANNOTATION_KEY_BYTES`) still bounds all keys together: a module
/// with tens of thousands of near-1 MiB subjects is still refused
/// instead of driving peak memory to the sum.
fn content_key_with(
    nodes: &[crate::ir::Inode],
    id: NodeId,
    framed: bool,
    work: &mut KeyWork,
) -> Result<String> {
    const KEY_BYTES: usize = 1 << 20;

    match render_key_exact(nodes, id, framed, KEY_BYTES, work)? {
        Some(key) => Ok(key),
        None => Ok(hashed_key(
            &subtree_digest(nodes, id, framed, work)?,
            framed,
        )),
    }
}

/// The hashed form of an over-budget ordering key.
///
/// The leading NUL byte is the point: no exact render starts with one
/// (every render starts with a node tag, and even a framed secret
/// renders as a length-prefixed `S:<hex digest>`), so a hashed key can
/// never equal — or sort among — the exact renders, and two hashed keys
/// order by their digest alone. The mode letter keeps the framed and
/// unframed digests visibly apart (they are computed from different
/// content: the framed render carries length prefixes, named-unit names,
/// schema-field slot markers and secret digests at their positions the
/// unframed one does not).
fn hashed_key(digest: &[u8; 32], framed: bool) -> String {
    let mut key = String::with_capacity(72);
    key.push('\0');
    key.push('H');
    key.push(if framed { 'f' } else { 'u' });
    key.push(':');
    key.push_str(&crate::ir::hash_hex(digest));
    key
}

/// A sink for the exact key render: it accumulates the render while it
/// fits in the budget and records the moment it runs past it, instead
/// of materialising a key that would then be thrown away.
struct KeySink {
    buf: String,
    total: usize,
    budget: usize,
    over: bool,
}

impl KeySink {
    fn new(budget: usize) -> Self {
        Self {
            buf: String::new(),
            total: 0,
            budget,
            over: false,
        }
    }

    fn push_str(&mut self, value: &str) {
        if self.over {
            return;
        }
        self.total = self.total.saturating_add(value.len());
        if self.total > self.budget {
            self.over = true;
            return;
        }
        self.buf.push_str(value);
    }

    fn push_char(&mut self, value: char) {
        if self.over {
            return;
        }
        self.total = self.total.saturating_add(value.len_utf8());
        if self.total > self.budget {
            self.over = true;
            return;
        }
        self.buf.push(value);
    }

    /// Write `value` exactly as the recursive render's `text()` did:
    /// length-prefixed when `framed` (a name may contain the separators
    /// the renderer uses, so an unframed key is not injective), bare
    /// otherwise. The prefix bytes count toward the budget like any
    /// other byte.
    fn push_text(&mut self, framed: bool, value: &str) {
        if framed {
            self.push_str(&format!("{}:", value.len()));
        }
        self.push_str(value);
    }
}

/// One pending step of the iterative key render.
///
/// The render is a depth-first walk with per-node prefix text, so a
/// flat action stack replaces the recursion: `Visit` expands one node
/// (prefix text inline, children pushed below), `Seq` resumes a
/// sequence node at its next item (item text inline, the child's visit
/// pushed above it), and `Comma` writes the `,` that follows one
/// Array/Table item after its subtree has rendered. At most ~2 entries
/// sit on the stack per level of depth, so the stack stays O(depth)
/// — a wide node never materialises its items up front.
enum RenderAction<'a> {
    Visit(NodeId),
    Comma,
    Seq(&'a crate::ir::Inode, usize),
}

// Test-only count of framed secret-digest hashes performed by the exact
// key render AND by the subtree digest, per thread: each `#[test]` runs
// on its own thread, so a thread-local count stays exact while the rest
// of the lib test suite runs in parallel in the same process. The
// counter is compiled out entirely outside `cfg(test)` (R2-INF-CANON-01
// review finding #1; rework 3 finding #5: the digest path hashes
// secrets too, so it must be counted here as well).
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static SECRET_DIGEST_HASH_CALLS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `SECRET_DIGEST_HASH_CALLS`.
#[cfg(test)]
fn secret_digest_hash_calls() -> usize {
    SECRET_DIGEST_HASH_CALLS.with(|calls| calls.get())
}

/// Test-only increment of `SECRET_DIGEST_HASH_CALLS`: one call per
/// `blake3::hash` of a secret in the framed render.
#[cfg(test)]
fn note_secret_digest_hash() {
    SECRET_DIGEST_HASH_CALLS.with(|calls| calls.set(calls.get() + 1));
}

// Test-only count of annotations EXAMINED by `annotation_signature`
// per call, per thread (same pattern as `SECRET_DIGEST_HASH_CALLS`):
// the pre-fix function filters the ENTIRE annotation list once per
// distinct tied subject, so N subjects x N annotations is N^2
// examinations; the fix indexes annotations by node once per pass,
// so each call examines only its own subject's annotations
// (R2-INF-CANON-01 rework 3 finding #2).
#[cfg(test)]
thread_local! {
    static ANNOTATION_SIGNATURE_SCANS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `ANNOTATION_SIGNATURE_SCANS`.
#[cfg(test)]
fn annotation_signature_scans() -> usize {
    ANNOTATION_SIGNATURE_SCANS.with(|calls| calls.get())
}

/// Test-only increment of `ANNOTATION_SIGNATURE_SCANS`: one call per
/// annotation examined while building one subject's signature.
#[cfg(test)]
fn note_annotation_signature_scan() {
    ANNOTATION_SIGNATURE_SCANS.with(|calls| calls.set(calls.get() + 1));
}

// Test-only maximum of the retained-parts bytes built by one
// `annotation_signature` call, per thread (same pattern as
// `SECRET_DIGEST_HASH_CALLS`): the parts of one call are the bytes one
// subject's signature holds at once, so the maximum over a pass bounds
// the allocation the signature itself performs (R2-INF-CANON-01 rework
// 5 finding #1: the parts must stay within one key cap plus one part).
// The counter is compiled out entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static MAX_ANNOTATION_SIGNATURE_PARTS_BYTES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `MAX_ANNOTATION_SIGNATURE_PARTS_BYTES`.
#[cfg(test)]
fn max_annotation_signature_parts_bytes() -> usize {
    MAX_ANNOTATION_SIGNATURE_PARTS_BYTES.with(|max| max.get())
}

/// Test-only record of an `annotation_signature` call's retained-parts
/// bytes: keeps the largest value seen on this thread.
#[cfg(test)]
fn note_annotation_signature_parts_bytes(retained: usize) {
    MAX_ANNOTATION_SIGNATURE_PARTS_BYTES.with(|max| max.set(max.get().max(retained)));
}

/// Test-only reset of `MAX_ANNOTATION_SIGNATURE_PARTS_BYTES`.
/// Rework 6 finding #8 (LOW): the counter is a thread high-water
/// mark, so a test that asserts on it must reset it first -- otherwise
/// a large parts build by an earlier test on the same thread leaks
/// into the reading. The #1 test calls this at its start, and the
/// scoping test below proves the reset works.
#[cfg(test)]
fn reset_max_annotation_signature_parts_bytes() {
    MAX_ANNOTATION_SIGNATURE_PARTS_BYTES.with(|max| max.set(0));
}

// Test-only total of the signature-part bytes BUILT (retained) by
// `annotation_signature` across one ordering pass, per thread (same
// pattern as `MAX_ANNOTATION_SIGNATURE_PARTS_BYTES`, but a total,
// not a high-water mark): the parts of one call bound the
// allocation of that call, but the PASS total is what the work
// budget must bound -- rework 10 finding #1 (HIGH) rebuilt one
// 63 MiB part per tied subject, charged once. Every part built
// flows through `SigFrame::retain`, so the counter is noted there,
// once per part retained. A part refused by the incremental key
// cap is built but not retained, so it escapes this total (bounded
// by one part; the #1 test does not exercise that path). The
// counter is compiled out entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static ANNOTATION_SIGNATURE_PART_BYTES_BUILT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `ANNOTATION_SIGNATURE_PART_BYTES_BUILT`.
#[cfg(test)]
fn annotation_signature_part_bytes_built() -> usize {
    ANNOTATION_SIGNATURE_PART_BYTES_BUILT.with(|total| total.get())
}

/// Test-only record of signature-part bytes built: one call per
/// part retained by `SigFrame::retain`, with the part length.
#[cfg(test)]
fn note_annotation_signature_part_built(bytes: usize) {
    ANNOTATION_SIGNATURE_PART_BYTES_BUILT.with(|total| total.set(total.get() + bytes));
}

/// Test-only reset of `ANNOTATION_SIGNATURE_PART_BYTES_BUILT`.
/// A test that asserts on it must reset it first -- otherwise a
// parts build by an earlier test on the same thread leaks into the
// reading (same reason as `reset_max_annotation_signature_parts_bytes`).
#[cfg(test)]
fn reset_annotation_signature_part_bytes_built() {
    ANNOTATION_SIGNATURE_PART_BYTES_BUILT.with(|total| total.set(0));
}

// Test-only total of the root-parts bytes hashed to build a digest
// task's root frame, per thread (same pattern as
// `ANNOTATION_SIGNATURE_PART_BYTES_BUILT`): the frame is built
// lazily at the entry step, AFTER the cycle/memo checks (rework 10
// finding #2, MEDIUM), so the counter is noted there, once per
// frame actually built, with the hashed parts bytes. A memo hit
// returns before the build and notes nothing -- that is the
// property the #2 test pins. Child frames built inside the walk
// (the delivery arm) are not root frames and are not counted.
// The counter is compiled out entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static SUBTREE_DIGEST_ROOT_FRAME_HASHED_BYTES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `SUBTREE_DIGEST_ROOT_FRAME_HASHED_BYTES`.
#[cfg(test)]
fn subtree_digest_root_frame_hashed_bytes() -> usize {
    SUBTREE_DIGEST_ROOT_FRAME_HASHED_BYTES.with(|total| total.get())
}

/// Test-only record of root-parts bytes hashed into a digest
/// task's root frame: one call per frame built at the entry step.
#[cfg(test)]
fn note_subtree_digest_root_frame_hashed_bytes(bytes: usize) {
    SUBTREE_DIGEST_ROOT_FRAME_HASHED_BYTES.with(|total| total.set(total.get() + bytes));
}

/// Test-only reset of `SUBTREE_DIGEST_ROOT_FRAME_HASHED_BYTES`.
/// A test that asserts on it must reset it first -- otherwise a
// frame built by an earlier test on the same thread leaks into
// the reading (same reason as
// `reset_max_annotation_signature_parts_bytes`).
#[cfg(test)]
fn reset_subtree_digest_root_frame_hashed_bytes() {
    SUBTREE_DIGEST_ROOT_FRAME_HASHED_BYTES.with(|total| total.set(0));
}

// Test-only total of the annotation-text bytes CLONED by `prepare`'s
// remap on the secrets-present (clone) branch, per thread (same
// pattern as `ANNOTATION_SIGNATURE_PART_BYTES_BUILT`): the remap
// moves each annotation text when no secret applies and clones it
// when secrets are present (rework 10 finding #7, LOW). The counter
// is noted once per annotation cloned on that branch, with the
// annotation's text bytes (Intent text, or Constraint source). It
// gates only the secrets-present branch (cloned == exactly the text):
// the old rework-11 gate asserted 0 cloned bytes on the no-secrets
// branch too, but that half was vacuous -- the counter is never noted
// on that branch, so it reads 0 whether the branch moves or clones
// (rework 12 finding F5, LOW). The no-secrets half is gated by the
// moved counter (`REMAP_ANNOTATION_MOVED`) instead. The counter is
// compiled out entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static REMAP_ANNOTATION_CLONED_BYTES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `REMAP_ANNOTATION_CLONED_BYTES`.
#[cfg(test)]
fn remap_annotation_cloned_bytes() -> usize {
    REMAP_ANNOTATION_CLONED_BYTES.with(|total| total.get())
}

/// Test-only record of annotation-text bytes cloned by the remap:
/// one call per annotation cloned on the secrets-present branch.
#[cfg(test)]
fn note_remap_annotation_cloned_bytes(bytes: usize) {
    REMAP_ANNOTATION_CLONED_BYTES.with(|total| total.set(total.get() + bytes));
}

/// Test-only reset of `REMAP_ANNOTATION_CLONED_BYTES`.
/// A test that asserts on it must reset it first -- otherwise a
// clone by an earlier test on the same thread leaks into the
// reading (same reason as `reset_max_annotation_signature_parts_bytes`).
#[cfg(test)]
fn reset_remap_annotation_cloned_bytes() {
    REMAP_ANNOTATION_CLONED_BYTES.with(|total| total.set(0));
}

// Test-only count of annotations the remap MOVES (rework 12 finding
// F5, LOW): the rework-11 gate's "no-secrets" half could not fail,
// because `REMAP_ANNOTATION_CLONED_BYTES` is only noted on the
// secrets-present branch. The moved counter is noted in the move arm,
// so a plain module asserts moved == 1 and cloned == 0, and a
// secreted module asserts moved == 0 and cloned == text.len().
// Honest limitation (rework 11 record section 32.5): no counter can
// catch a clone reintroduced INSIDE the move branch without a note
// site -- the counter proves the move arm is taken, not what it does.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static REMAP_ANNOTATION_MOVED: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `REMAP_ANNOTATION_MOVED`.
#[cfg(test)]
fn remap_annotation_moved() -> usize {
    REMAP_ANNOTATION_MOVED.with(|total| total.get())
}

/// Test-only record of one annotation moved by the remap.
#[cfg(test)]
fn note_remap_annotation_moved() {
    REMAP_ANNOTATION_MOVED.with(|total| total.set(total.get() + 1));
}

/// Test-only reset of `REMAP_ANNOTATION_MOVED`.
/// A test that asserts on it must reset it first -- otherwise moves
/// counted by an earlier test on the same thread leak into the reading
/// (same reason as `reset_remap_annotation_cloned_bytes`).
#[cfg(test)]
fn reset_remap_annotation_moved() {
    REMAP_ANNOTATION_MOVED.with(|total| total.set(0));
}

// Test-only total of the bytes actually fed to the Blake3 hasher by
// `incoming_annotation_reference_digest`, per thread (same pattern as
// `REMAP_ANNOTATION_CLONED_BYTES`): the digest must charge the pass
// work budget BEFORE hashing each pair (rework 12 finding F4,
// MEDIUM), so the hashed bytes can never exceed the budget by more
// than one pair. The counter is noted once per pair hashed, with
// that pair's bytes (source + key + 16). The counter is compiled out
// entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static INCOMING_DIGEST_HASHED_BYTES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `INCOMING_DIGEST_HASHED_BYTES`.
#[cfg(test)]
fn incoming_digest_hashed_bytes() -> usize {
    INCOMING_DIGEST_HASHED_BYTES.with(|total| total.get())
}

/// Test-only record of bytes hashed by the incoming digest: one call
/// per (source, key) pair actually fed to the hasher.
#[cfg(test)]
fn note_incoming_digest_hashed_bytes(bytes: usize) {
    INCOMING_DIGEST_HASHED_BYTES.with(|total| total.set(total.get() + bytes));
}

/// Test-only reset of `INCOMING_DIGEST_HASHED_BYTES`.
/// A test that asserts on it must reset it first -- otherwise bytes
/// hashed by an earlier test on the same thread leak into the reading
/// (same reason as `reset_remap_annotation_cloned_bytes`).
#[cfg(test)]
fn reset_incoming_digest_hashed_bytes() {
    INCOMING_DIGEST_HASHED_BYTES.with(|total| total.set(0));
}

// Test-only total of the bytes actually materialised into the `refs`
// vector by `incoming_annotation_reference_digest`, per thread (same
// pattern as `INCOMING_DIGEST_HASHED_BYTES`): the digest must charge
// the pass work budget BEFORE materialising each pair
// (CAND-CANON01-RW12-F1, CRITICAL), so the built bytes can never
// exceed the budget by more than one pair. The counter is noted once
// per pair pushed, with that pair's bytes (source + key + 16). The
// counter is compiled out entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static INCOMING_DIGEST_BUILT_BYTES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `INCOMING_DIGEST_BUILT_BYTES`.
#[cfg(test)]
fn incoming_digest_built_bytes() -> usize {
    INCOMING_DIGEST_BUILT_BYTES.with(|total| total.get())
}

/// Test-only record of bytes materialised by the incoming digest: one
/// call per (source, key) pair actually pushed into the `refs` vector.
#[cfg(test)]
fn note_incoming_digest_built_bytes(bytes: usize) {
    INCOMING_DIGEST_BUILT_BYTES.with(|total| total.set(total.get() + bytes));
}

/// Test-only reset of `INCOMING_DIGEST_BUILT_BYTES`.
/// A test that asserts on it must reset it first -- otherwise bytes
/// built by an earlier test on the same thread leak into the reading
/// (same reason as `reset_incoming_digest_hashed_bytes`).
#[cfg(test)]
fn reset_incoming_digest_built_bytes() {
    INCOMING_DIGEST_BUILT_BYTES.with(|total| total.set(0));
}

/// Test-only text bytes of one annotation: the bytes the remap clones
/// for it. An `AiImmutable` annotation carries no text.
#[cfg(test)]
fn remap_annotation_text_bytes(annotation: &Annotation) -> usize {
    match &annotation.kind {
        AnnotationKind::Intent(text) => text.len(),
        AnnotationKind::Constraint { source, .. } => source.len(),
        AnnotationKind::AiImmutable(_) => 0,
    }
}

// Test-only count of the annotation-graph sweeps
// `check_annotation_graph` actually runs, per thread (same pattern
// as `ANNOTATION_SIGNATURE_SCANS`): the encoder sweep must not run
// at all when no annotation is a constraint (rework 9 finding #4,
// LOW) -- it allocates CSR arrays and two incoming/queue pairs and
// walks every node for a graph that has no annotation edge. The
// counter is noted once per call that proceeds past the early
// return, so a test can prove the annotation-free encode skips the
// sweep while a constrained encode still runs it. The counter is
// compiled out entirely outside `cfg(test)`.
// (A plain comment, not rustdoc: rustdoc does not document macro
// invocations, and a /// here warns unused_doc_comments.)
#[cfg(test)]
thread_local! {
    static ANNOTATION_GRAPH_SWEEPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Test-only read of `ANNOTATION_GRAPH_SWEEPS`.
#[cfg(test)]
fn annotation_graph_sweeps() -> usize {
    ANNOTATION_GRAPH_SWEEPS.with(|calls| calls.get())
}

/// Test-only increment of `ANNOTATION_GRAPH_SWEEPS`: one call per
/// `check_annotation_graph` call that proceeds past the early return.
#[cfg(test)]
fn note_annotation_graph_sweep() {
    ANNOTATION_GRAPH_SWEEPS.with(|calls| calls.set(calls.get() + 1));
}

/// Test-only reset of `ANNOTATION_GRAPH_SWEEPS`.
/// A test that asserts on it must reset it first -- otherwise a
/// sweep run by an earlier test on the same thread leaks into the
/// reading (same reason as `reset_max_annotation_signature_parts_bytes`).
#[cfg(test)]
fn reset_annotation_graph_sweeps() {
    ANNOTATION_GRAPH_SWEEPS.with(|calls| calls.set(0));
}

/// Render a subject's content key exactly, or report that it runs past
/// `budget` bytes.
///
/// Returns `Ok(Some(key))` when the render fits, `Ok(None)` when it
/// runs past the budget (the caller then takes the digest path), and
/// `Err` for a dangling reference. The render aborts the moment the
/// budget is passed, so the attempt costs O(budget) work in rendered
/// bytes: every node emits at least one byte, and a shared subtree is
/// re-walked only until the budget trips. The *hashing* work is not
/// bounded by the budget -- a shared secret would be re-hashed once
/// per occurrence -- so the framed secret digest is memoised per node
/// id for the duration of the whole ordering pass (see
/// `render_key_prefix` and `KeyWork`): each distinct secret node is
/// hashed at most once per pass, and the total hashing is O(distinct
/// secret bytes) per pass (R2-INF-CANON-01 review finding #1, re-review
/// finding #1). Only ABORTED attempts are charged to the pass work
/// budget (`KeyWork`) by this function: a successful render's bytes are
/// already counted by `MAX_ANNOTATION_KEY_BYTES` as a kept key, so
/// charging them again here would double-bill them -- and an aborted
/// attempt is charged only up to the render budget, because the single
/// giant push that trips the budget is never copied into the buffer
/// (rework 3 finding #4). The exception is a successful render computed
/// for an annotation signature: `annotation_signature` charges
/// `rendered.len()` itself (rework 5 finding #3), because that render
/// is transient -- hashed into the subtree-annotation digest and
/// dropped, or copied into the tie key while the render work itself is
/// never counted as a kept key. N tied subjects still cannot multiply
/// one render's work N times: each aborted attempt costs up to one
/// budget of real work, and the pass budget trips past 64 MiB of it.
fn render_key_exact(
    nodes: &[crate::ir::Inode],
    id: NodeId,
    framed: bool,
    budget: usize,
    work: &mut KeyWork,
) -> Result<Option<String>> {
    // Defence-in-depth: a cycle cannot reach here (`prepare()`
    // validates acyclicity before the order is derived), but a cyclic
    // graph would push forever — the valve turns that into an error
    // instead of an unbounded stack. The valve caps retained
    // `RenderAction` entries (65,536), not levels of depth, so what
    // it admits depends on the subject's shape: a nested
    // single-element `Array` chain retains ~2 entries per level of
    // depth (a sequence driver plus a pending comma), so the valve
    // admits such chains up to about 32,768 levels deep and refuses
    // deeper ones with `infinity/limit` (kind "annotation key
    // render stack"), while a `Unary` chain retains almost nothing
    // per level (each `Unary` pushes only a `Visit` for its operand,
    // popped before the length check) and does not trip the valve at
    // these depths (row 1499). The valve is a fixed cap, not derived from
    // `Limits`: on the default path depth is capped at 4096 by
    // validate, so this is 8x headroom over the largest valid stack
    // there -- but under `encode_with_limits` a caller's `max_depth`
    // above 4096 admits deeper modules, and an annotated subject past
    // the valve is refused even though its depth is inside the
    // caller's ceiling (row 1366).
    const MAX_RENDER_STACK: usize = 65_536;

    let mut sink = KeySink::new(budget);
    // The framed secret digests are memoised for the whole ordering
    // pass in `work`: a shared secret node is hashed once, however many
    // tied subjects render it (R2-INF-CANON-01 re-review #1).
    let mut stack: Vec<RenderAction<'_>> = Vec::new();
    stack.push(RenderAction::Visit(id));
    while let Some(action) = stack.pop() {
        if stack.len() > MAX_RENDER_STACK {
            // Rework 3 finding #7b (LOW): a work limit is reported as
            // `infinity/limit`, like every other ceiling in this path
            // -- not `Error::Encode`, which has no stable code.
            return Err(Error::Limit {
                kind: "annotation key render stack",
                limit: MAX_RENDER_STACK as u64,
            });
        }
        match action {
            RenderAction::Visit(node_id) => {
                let Some(node) = nodes.get(node_id.index()) else {
                    return Err(Error::EncodeDangling(node_id.0));
                };
                render_key_prefix(node_id, node, framed, &mut sink, &mut stack, work)?;
            }
            RenderAction::Comma => sink.push_char(','),
            RenderAction::Seq(node, index) => {
                render_key_seq_item(node, index, framed, &mut sink, &mut stack);
            }
        }
        if sink.over {
            // An aborted attempt still did the work: charge the bytes it
            // rendered before the budget tripped (R2-INF-CANON-01
            // re-review #1) -- but only up to the budget. `sink.total`
            // counts the whole final push that tripped it, including a
            // single giant string that was never copied into the buffer;
            // charging past the budget billed bytes never processed and
            // refused legal modules (rework 3 finding #4: 15 tied
            // subjects sharing one 2 MiB string). Real work per aborted
            // attempt is at most ~budget (the buffer holds at most
            // `budget` copied bytes, and every visited node emits at
            // least one byte).
            work.charge(sink.total.min(budget))?;
            return Ok(None);
        }
    }
    // A successful render is NOT charged to the work budget: its bytes
    // are a kept key, already counted by `MAX_ANNOTATION_KEY_BYTES`
    // (rework 3 finding #4, option (b)).
    Ok(Some(sink.buf))
}

/// Write one node's prefix text and push its children, in render
/// order. This is the old recursive `render()`'s per-node arm with the
/// recursive calls replaced by pushes: children are pushed in reverse
/// execution order, so the first child is on top.
fn render_key_prefix<'a>(
    node_id: NodeId,
    node: &'a crate::ir::Inode,
    framed: bool,
    sink: &mut KeySink,
    stack: &mut Vec<RenderAction<'a>>,
    work: &mut KeyWork,
) -> Result<()> {
    use crate::ir::Inode as I;
    match node {
        I::Null => sink.push_char('n'),
        I::Bool(value) => sink.push_char(if *value { 't' } else { 'f' }),
        I::Int(value) => {
            sink.push_char('i');
            sink.push_text(framed, &value.to_string());
        }
        I::Float(value) => {
            sink.push_char('d');
            sink.push_text(framed, &value.to_bits().to_string());
        }
        I::Str(value) => {
            sink.push_char('s');
            sink.push_text(framed, &value.len().to_string());
            sink.push_char(':');
            sink.push_text(framed, value);
        }
        I::DurationMs(ms) => {
            sink.push_char('m');
            sink.push_text(framed, &ms.to_string());
        }
        I::Quantity { value, unit } => {
            sink.push_char('q');
            sink.push_text(framed, &unit.discriminant().to_string());
            if framed {
                // Every named unit shares one discriminant; without the
                // name two units render identically.
                if let UnitTag::Named(name) = unit {
                    sink.push_char('n');
                    sink.push_text(framed, name);
                }
            }
            sink.push_char(':');
            stack.push(RenderAction::Visit(*value));
        }
        I::Array { .. } => {
            sink.push_char('[');
            stack.push(RenderAction::Seq(node, 0));
        }
        I::Table { .. } => {
            sink.push_char('{');
            stack.push(RenderAction::Seq(node, 0));
        }
        // A secret's content is never part of any key. The unframed
        // render folds every secret to one constant (the primary key
        // is kept byte-identical); the framed render — used only to
        // break ties between equal primary keys — carries the
        // secret's Blake3 digest at its position, so two subjects that
        // differ only in which secret sits where order differently
        // instead of falling back to the arena id (R2-INF-CANON-01).
        // A digest is order-revealing, not the bytes.
        I::Secret(secret) => {
            if framed {
                // Memoised per node id for the duration of the whole
                // ordering pass (`KeyWork`): a shared secret is hashed
                // once, however many tied subjects render it. The
                // digest -- never the bytes -- is what the key carries,
                // exactly as before, so the key is unchanged
                // (R2-INF-CANON-01 review finding #1, re-review
                // finding #1). The secret bytes are charged to the pass
                // work budget once, when first hashed.
                let digest = match work.secret_digests.get(&node_id) {
                    Some(digest) => *digest,
                    None => {
                        work.charge(secret.expose().len())?;
                        #[cfg(test)]
                        note_secret_digest_hash();
                        let digest = *blake3::hash(secret.expose()).as_bytes();
                        // Rework 6 finding #6 (LOW): bound the memo
                        // like the other two pass memos. Past the cap
                        // the digest is still used for this render,
                        // just not stored -- a later occurrence
                        // re-hashes, charged to the work budget.
                        if work.secret_digests.len() < MAX_PASS_DIGEST_MEMO_ENTRIES {
                            work.secret_digests.insert(node_id, digest);
                        }
                        digest
                    }
                };
                sink.push_text(framed, &format!("S:{}", crate::ir::hash_hex(&digest)));
            } else {
                sink.push_text(framed, "SECRET");
            }
        }
        I::SecretRef { locator } => {
            sink.push_char('S');
            stack.push(RenderAction::Visit(*locator));
        }
        I::Ref(target) => {
            sink.push_char('R');
            stack.push(RenderAction::Visit(*target));
        }
        I::Env { name, default } => {
            sink.push_char('E');
            sink.push_text(framed, name);
            sink.push_char(':');
            if let Some(default) = default {
                stack.push(RenderAction::Visit(*default));
            }
        }
        I::Ident(name) => {
            sink.push_char('I');
            sink.push_text(framed, name);
        }
        I::Interpolate { .. } => {
            sink.push_char('T');
            stack.push(RenderAction::Seq(node, 0));
        }
        I::Binary { op, lhs, rhs } => {
            sink.push_char('b');
            sink.push_text(framed, op.as_str());
            sink.push_char(':');
            stack.push(RenderAction::Visit(*rhs));
            stack.push(RenderAction::Visit(*lhs));
        }
        I::Unary { op, expr } => {
            sink.push_char('u');
            sink.push_text(framed, op.as_str());
            sink.push_char(':');
            stack.push(RenderAction::Visit(*expr));
        }
        I::Constrained { target, constraint } => {
            sink.push_char('c');
            render_key_constraint(constraint, framed, sink);
            stack.push(RenderAction::Visit(*target));
        }
        I::Patch(op) => {
            sink.push_char('p');
            match op {
                crate::ir::PatchOp::Set { path, value } => {
                    sink.push_char('s');
                    sink.push_text(framed, path);
                    stack.push(RenderAction::Visit(*value));
                }
                crate::ir::PatchOp::Remove { path } => {
                    sink.push_char('r');
                    sink.push_text(framed, path);
                }
                crate::ir::PatchOp::Rename { from, to } => {
                    sink.push_char('n');
                    sink.push_text(framed, from);
                    sink.push_text(framed, to);
                }
            }
        }
        I::SchemaField(spec) => {
            sink.push_char('F');
            render_key_type_spec(&spec.typ, framed, sink);
            stack.push(RenderAction::Seq(node, 0));
        }
        I::SchemaTable { closed, .. } => {
            sink.push_char('G');
            sink.push_char(if *closed { '1' } else { '0' });
            stack.push(RenderAction::Seq(node, 0));
        }
        I::SchemaArray { element } => {
            sink.push_char('A');
            stack.push(RenderAction::Visit(*element));
        }
        I::Semantic { tag, inner } => {
            sink.push_char('y');
            sink.push_text(framed, tag.as_str());
            stack.push(RenderAction::Visit(*inner));
        }
        I::ContentAddressed { media_type, data } => {
            sink.push_char('C');
            stack.push(RenderAction::Visit(*data));
            stack.push(RenderAction::Visit(*media_type));
        }
        I::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            sink.push_char('B');
            sink.push_text(framed, &crate::ir::hash_hex(hash));
            sink.push_text(framed, &size.to_string());
            sink.push_char(if *tainted { '1' } else { '0' });
            sink.push_text(framed, media_type);
            if let Some(payload) = payload {
                sink.push_text(framed, &payload.len().to_string());
            }
        }
    }
    Ok(())
}

/// Write a constraint's payload, exactly as the old render did: the
/// `Constraint` `Debug` redacts enum members and pattern text to a
/// fixed marker, which would give two different constraints the same
/// ordering key, so the payload is rendered explicitly instead.
fn render_key_constraint(constraint: &crate::ir::Constraint, framed: bool, sink: &mut KeySink) {
    use crate::ir::Constraint as C;
    match constraint {
        C::MinMax { min, max } => {
            sink.push_char('M');
            for bound in [min, max] {
                match bound {
                    Some(value) => {
                        sink.push_char('v');
                        sink.push_text(framed, &value.to_string());
                    }
                    None => sink.push_char('-'),
                }
            }
        }
        C::Enum(items) => {
            sink.push_char('e');
            // The encoder sorts enum members; the key must too.
            let mut ordered: Vec<&String> = items.iter().collect();
            ordered.sort();
            for item in ordered {
                sink.push_text(framed, &item.len().to_string());
                sink.push_char(':');
                sink.push_text(framed, item);
            }
        }
        C::Pattern(pattern) => {
            sink.push_char('p');
            sink.push_text(framed, &pattern.len().to_string());
            sink.push_char(':');
            sink.push_text(framed, pattern);
        }
        C::Odd => sink.push_char('o'),
        C::Custom(value) => {
            sink.push_char('x');
            sink.push_text(framed, &value.len().to_string());
            sink.push_char(':');
            sink.push_text(framed, value);
        }
    }
}

/// Write a schema field's type payload, exactly as the old render did:
/// every id-bearing field is followed (as a child); only the type
/// itself and the textual fields are written here.
fn render_key_type_spec(spec: &crate::ir::TypeSpec, framed: bool, sink: &mut KeySink) {
    use crate::ir::TypeSpec as T;
    match spec {
        T::Enum(members) => {
            sink.push_char('E');
            // The encoder sorts members before interning, so the key
            // sorts them too: insertion order must not reach the hash.
            let mut ordered: Vec<&String> = members.iter().collect();
            ordered.sort();
            for member in ordered {
                sink.push_text(framed, &member.len().to_string());
                sink.push_char(':');
                sink.push_text(framed, member);
            }
        }
        T::Table { closed } => {
            sink.push_char('T');
            sink.push_char(if *closed { '1' } else { '0' });
        }
        other => sink.push_text(framed, &format!("{other:?}")),
    }
}

/// Render one item of a sequence node (`Array`, `Table`,
/// `Interpolate`, `SchemaField`, `SchemaTable`), or the node's
/// closing text when the items run out.
///
/// The item's pre-child text is written inline; the child's visit is
/// pushed above the re-pushed driver, so the child renders before the
/// next item starts — and a `,` (Array/Table only) is pushed between
/// them, so it is written after the child's subtree, as the render did.
fn render_key_seq_item<'a>(
    node: &'a crate::ir::Inode,
    index: usize,
    framed: bool,
    sink: &mut KeySink,
    stack: &mut Vec<RenderAction<'a>>,
) {
    use crate::ir::Inode as I;
    match node {
        I::Array { elements } => {
            let Some(element) = elements.get(index) else {
                sink.push_char(']');
                return;
            };
            stack.push(RenderAction::Seq(node, index + 1));
            stack.push(RenderAction::Comma);
            stack.push(RenderAction::Visit(*element));
        }
        I::Table { fields } => {
            let Some((name, value)) = fields.get(index) else {
                sink.push_char('}');
                return;
            };
            sink.push_text(framed, &name.len().to_string());
            sink.push_char(':');
            sink.push_text(framed, name);
            sink.push_char('=');
            stack.push(RenderAction::Seq(node, index + 1));
            stack.push(RenderAction::Comma);
            stack.push(RenderAction::Visit(*value));
        }
        I::Interpolate { parts } => {
            let Some(part) = parts.get(index) else {
                sink.push_char('t');
                return;
            };
            match part {
                crate::ir::InterpPart::Literal(literal) => {
                    sink.push_char('l');
                    sink.push_text(framed, &literal.len().to_string());
                    sink.push_char(':');
                    sink.push_text(framed, literal);
                    stack.push(RenderAction::Seq(node, index + 1));
                }
                crate::ir::InterpPart::Expr(expr) => {
                    sink.push_char('e');
                    stack.push(RenderAction::Seq(node, index + 1));
                    stack.push(RenderAction::Visit(*expr));
                }
            }
        }
        I::SchemaField(spec) => {
            // The slots in order; only the present ones are items.
            let mut seen = 0;
            let mut found: Option<(usize, NodeId)> = None;
            for (slot, node) in [
                spec.min,
                spec.max,
                spec.min_len,
                spec.max_len,
                spec.pattern,
                spec.default,
            ]
            .into_iter()
            .enumerate()
            {
                if let Some(node) = node {
                    if seen == index {
                        found = Some((slot, node));
                        break;
                    }
                    seen += 1;
                }
            }
            let Some((slot, child)) = found else {
                if let Some(spec_text) = &spec.deprecated {
                    sink.push_char('!');
                    sink.push_text(framed, spec_text);
                }
                return;
            };
            if framed {
                // `min` and `max` both pointing at the same node used to
                // render identically.
                sink.push_char(char::from(b'a' + slot as u8));
            }
            stack.push(RenderAction::Seq(node, index + 1));
            stack.push(RenderAction::Visit(child));
        }
        I::SchemaTable { fields, .. } => {
            let Some((name, value)) = fields.get(index) else {
                return;
            };
            sink.push_text(framed, name);
            sink.push_char('=');
            stack.push(RenderAction::Seq(node, index + 1));
            stack.push(RenderAction::Visit(*value));
        }
        // `Seq` is only ever pushed for a sequence node.
        _ => unreachable!("a sequence driver holds a sequence node"),
    }
}

/// One frame of the iterative subtree digest: a node whose own payload
/// is already in its hasher and whose children are being folded in,
/// in order.
struct DigestFrame {
    id: NodeId,
    hasher: blake3::Hasher,
    children: Vec<NodeId>,
    next: usize,
}

impl DigestFrame {
    fn new(id: NodeId, node: &crate::ir::Inode, framed: bool, work: &mut KeyWork) -> Self {
        let mut hasher = blake3::Hasher::new();
        digest_own(&mut hasher, id, node, framed, work);
        Self {
            id,
            hasher,
            children: node.children(),
            next: 0,
        }
    }
}

/// The payload bytes `digest_own` hashes for one node: the string
/// and secret bytes (the secret's digest, never the bytes, is what the
/// hash carries -- but the hash still reads every secret byte), the
/// field names, and the literal parts. Scalars cost one unit of work
/// (charged by the caller); the count here is the byte length only
/// (R2-INF-CANON-01 re-review #1).
fn digest_payload_bytes(node: &crate::ir::Inode) -> usize {
    use crate::ir::Inode as I;
    match node {
        I::Str(value) => value.len(),
        I::Secret(secret) => secret.expose().len(),
        I::Table { fields } => fields.iter().map(|(name, _)| name.len()).sum(),
        I::Env { name, .. } => name.len(),
        I::Ident(name) => name.len(),
        I::Interpolate { parts } => parts
            .iter()
            .map(|part| match part {
                InterpPart::Literal(literal) => literal.len(),
                InterpPart::Expr(_) => 0,
            })
            .sum(),
        I::Binary { op, .. } => op.as_str().len(),
        I::Unary { op, .. } => op.as_str().len(),
        I::Constrained { constraint, .. } => match constraint {
            crate::ir::Constraint::MinMax { .. } | crate::ir::Constraint::Odd => 0,
            crate::ir::Constraint::Enum(items) => items.iter().map(String::len).sum(),
            crate::ir::Constraint::Pattern(pattern) => pattern.len(),
            crate::ir::Constraint::Custom(value) => value.len(),
        },
        I::Patch(op) => match op {
            PatchOp::Set { path, .. } | PatchOp::Remove { path } => path.len(),
            PatchOp::Rename { from, to } => from.len() + to.len(),
        },
        I::SchemaField(spec) => {
            let deprecated = spec.deprecated.as_ref().map_or(0, String::len);
            let types = match &spec.typ {
                TypeSpec::Enum(members) => members.iter().map(String::len).sum(),
                _ => 0,
            };
            deprecated + types
        }
        I::SchemaTable { fields, .. } => fields.iter().map(|(name, _)| name.len()).sum(),
        I::Semantic { tag, .. } => tag.as_str().len(),
        I::Blob { media_type, .. } => media_type.len(),
        I::Quantity {
            unit: UnitTag::Named(name),
            ..
        } => name.len(),
        I::Quantity { .. } => 0,
        _ => 0,
    }
}

/// A content digest for a subtree, used as the ordering key when the
/// exact render runs past 1 MiB.
///
/// The digest is a Blake3 tree hash: each node's digest covers a
/// length-prefixed encoding of the node's own payload — exactly the
/// content the exact render writes, including the framed-only parts
/// (named-unit names, schema-field slot markers) — followed by the
/// 32-byte digests of its children in order. Two subtrees with
/// different renders have different digests unless Blake3 collides
/// (the same assumption the format already makes for content
/// addressing); two with equal renders have equal digests.
///
/// The walk is iterative (an explicit stack of frames holding a
/// running hasher each) and memoised by node id within the walk (the
/// local `memo`), with every popped frame shared in the pass cache
/// (`KeyWork::subtree_digests`) while the memo holds less than
/// `MAX_PASS_DIGEST_MEMO_BYTES` of digests: a shared subtree is hashed
/// once per walk, so a doubling DAG costs O(subtree nodes + payload
/// bytes) per walk, never O(render bytes), and across walks a shared
/// subtree is reused instead of re-walked. Past the memo cap a later
/// walk re-walks the un-memoised nodes -- but each re-walk is charged
/// to the pass work budget (one unit per node plus its payload bytes,
/// see `digest_payload_bytes`), so N tied subjects sharing one subtree
/// cannot multiply the walk N times without tripping the budget
/// (R2-INF-CANON-01 re-review #1). Rework 3 finding #7a's root-only
/// rule is superseded by this bounded sharing (rework 4 finding #3):
/// root-only re-hashed a shared string once per subject per mode,
/// which moved the work-budget boundary down and refused modules
/// inside `Limits`; the cap -- not root-only -- is what bounds the
/// transient now.
fn subtree_digest(
    nodes: &[crate::ir::Inode],
    root: NodeId,
    framed: bool,
    work: &mut KeyWork,
) -> Result<[u8; 32]> {
    let Some(root_node) = nodes.get(root.index()) else {
        return Err(Error::EncodeDangling(root.0));
    };
    // Shared with the whole ordering pass: a subtree already hashed for
    // another subject is reused, never re-walked.
    if let Some(digest) = work.subtree_digests.get(&(root, framed)).copied() {
        return Ok(digest);
    }
    // Charge the root's own walk before hashing it.
    work.charge(1 + digest_payload_bytes(root_node))?;
    // Memoised by node id: a shared subtree is hashed once. Worst case
    // the memo holds one 32-byte digest per node of the subject — a
    // pathological 4M-node single subject costs ~200 MB transient — but
    // that only ever happens for a subject the old key refused outright,
    // and the module itself is already that large.
    let mut memo: HashMap<NodeId, [u8; 32]> = HashMap::new();
    // Defence-in-depth: a cycle cannot reach here (`prepare()`
    // validates acyclicity before the order is derived), but without
    // this set a cyclic graph would push frames forever.
    let mut in_progress: HashSet<NodeId> = HashSet::new();
    in_progress.insert(root);
    let mut stack = vec![DigestFrame::new(root, root_node, framed, work)];
    while !stack.is_empty() {
        // Short borrows only: the frame is never held across a push or
        // a pop of the stack itself.
        let next_child = {
            let frame = stack
                .last()
                .expect("the loop only runs on a non-empty stack");
            if frame.next < frame.children.len() {
                Some(frame.children[frame.next])
            } else {
                None
            }
        };
        if let Some(child) = next_child {
            {
                let frame = stack
                    .last_mut()
                    .expect("the loop only runs on a non-empty stack");
                frame.next += 1;
            }
            if let Some(digest) = memo.get(&child) {
                let frame = stack
                    .last_mut()
                    .expect("the loop only runs on a non-empty stack");
                frame.hasher.update(digest);
                continue;
            }
            // Shared with the whole ordering pass: a subtree already
            // hashed for another subject is reused, never re-walked.
            if let Some(digest) = work.subtree_digests.get(&(child, framed)).copied() {
                let frame = stack
                    .last_mut()
                    .expect("the loop only runs on a non-empty stack");
                frame.hasher.update(&digest);
                memo.insert(child, digest);
                continue;
            }
            if !in_progress.insert(child) {
                return Err(Error::Cycle { node: child.0 });
            }
            let Some(node) = nodes.get(child.index()) else {
                return Err(Error::EncodeDangling(child.0));
            };
            // Charge the walk: one unit per node plus its payload bytes
            // (R2-INF-CANON-01 re-review #1).
            work.charge(1 + digest_payload_bytes(node))?;
            stack.push(DigestFrame::new(child, node, framed, work));
            continue;
        }
        let frame = stack
            .pop()
            .expect("the loop only runs on a non-empty stack");
        let digest = *frame.hasher.finalize().as_bytes();
        in_progress.remove(&frame.id);
        memo.insert(frame.id, digest);
        // Rework 4 finding #3 (MEDIUM): every popped frame is shared
        // with the pass memo again -- rework 3 finding #7a's root-only
        // rule is superseded (see the `subtree_digest` docs). The
        // insert is skipped past `MAX_PASS_DIGEST_MEMO_BYTES` of stored
        // digests, so the memo stays bounded and a later walk re-walks
        // the un-memoised nodes, charged to the work budget.
        if work.subtree_digests.len() < MAX_PASS_DIGEST_MEMO_ENTRIES {
            work.subtree_digests.insert((frame.id, framed), digest);
        }
        if let Some(parent) = stack.last_mut() {
            parent.hasher.update(&digest);
        } else {
            return Ok(digest);
        }
    }
    unreachable!("the stack starts non-empty and only empties by returning the root digest");
}

/// Feed one length-prefixed byte string into a digest hasher: the
/// length makes the encoding unambiguous, so `"ab" + "c"` and `"a" +
/// "bc"` can never hash alike.
fn digest_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn digest_str(hasher: &mut blake3::Hasher, value: &str) {
    digest_bytes(hasher, value.as_bytes());
}

fn digest_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn digest_bool(hasher: &mut blake3::Hasher, value: bool) {
    hasher.update(&[u8::from(value)]);
}

/// Feed one node's own payload into its digest hasher: the variant
/// tag, every scalar and string the exact render writes for this node
/// (including the framed-only parts — named-unit names and
/// schema-field slot markers), and the structure that says where the
/// children go (counts, field names, part kinds, slot presence). The
/// children themselves are folded in by the caller, as their 32-byte
/// digests, in `children()` order.
///
/// This mirrors the exact render's distinctions exactly, and nothing
/// else: an unframed secret contributes the same fixed marker, a framed
/// one contributes its Blake3 digest (never the bytes, in either case),
/// blob payloads contribute only their length, and no arena id is ever
/// fed — so equal renders give equal digests, different renders give
/// different digests (up to a Blake3 collision), and the digest can
/// stand in for the render as the ordering key. A framed secret's digest
/// comes from the pass memo shared with the exact render
/// (`KeyWork::secret_digests`), so each distinct secret is hashed once
/// per pass, not once per path (rework 3 finding #5) — the "once per
/// pass" claims in `render_key_exact` and `subtree_digest` hold for
/// both paths.
fn digest_own(
    hasher: &mut blake3::Hasher,
    id: NodeId,
    node: &crate::ir::Inode,
    framed: bool,
    work: &mut KeyWork,
) {
    use crate::ir::Inode as I;
    match node {
        // One distinct tag byte per variant; the tags are internal to
        // this hash and need no relation to the render's tag chars.
        I::Null => {
            hasher.update(&[0x01]);
        }
        I::Bool(value) => {
            hasher.update(&[0x02]);
            digest_bool(hasher, *value);
        }
        I::Int(value) => {
            hasher.update(&[0x03]);
            hasher.update(&value.to_le_bytes());
        }
        I::Float(value) => {
            hasher.update(&[0x04]);
            hasher.update(&value.to_bits().to_le_bytes());
        }
        I::Str(value) => {
            hasher.update(&[0x05]);
            digest_str(hasher, value);
        }
        I::DurationMs(ms) => {
            hasher.update(&[0x06]);
            digest_u64(hasher, *ms);
        }
        I::Quantity { unit, .. } => {
            hasher.update(&[0x07]);
            hasher.update(&unit.discriminant().to_le_bytes());
            if framed {
                if let UnitTag::Named(name) = unit {
                    digest_str(hasher, name);
                }
            }
        }
        I::Array { elements } => {
            hasher.update(&[0x08]);
            digest_u64(hasher, elements.len() as u64);
        }
        I::Table { fields } => {
            hasher.update(&[0x09]);
            digest_u64(hasher, fields.len() as u64);
            for (name, _) in fields {
                digest_str(hasher, name);
            }
        }
        // A secret's content is never part of any key. The unframed
        // digest folds every secret to one constant, mirroring the
        // unframed render; the framed digest feeds the secret's Blake3
        // digest instead, mirroring the framed render, so the hashed
        // form of an over-budget framed key stays position-sensitive
        // too (R2-INF-CANON-01).
        I::Secret(secret) => {
            hasher.update(&[0x0a]);
            if framed {
                // Rework 3 finding #5 (LOW): the framed secret digest
                // is shared with the exact render through the pass
                // memo (`KeyWork::secret_digests`) -- hashing here
                // directly let a secret inside both an over-1 MiB
                // subject (digest path) and an exact key be hashed
                // twice per pass, and the counter could never observe
                // it. No charge here: the walk already charged the
                // secret's payload bytes when this frame was created
                // (`digest_payload_bytes`), so charging again would
                // double-bill the same bytes.
                let digest = match work.secret_digests.get(&id) {
                    Some(digest) => *digest,
                    None => {
                        #[cfg(test)]
                        note_secret_digest_hash();
                        let digest = *blake3::hash(secret.expose()).as_bytes();
                        // Rework 6 finding #6 (LOW): bound the memo
                        // like the other two pass memos (see the
                        // render site above).
                        if work.secret_digests.len() < MAX_PASS_DIGEST_MEMO_ENTRIES {
                            work.secret_digests.insert(id, digest);
                        }
                        digest
                    }
                };
                hasher.update(&digest);
            } else {
                digest_str(hasher, "SECRET");
            }
        }
        I::SecretRef { .. } => {
            hasher.update(&[0x0b]);
        }
        I::Ref(_) => {
            hasher.update(&[0x0c]);
        }
        I::Env { name, default } => {
            hasher.update(&[0x0d]);
            digest_str(hasher, name);
            digest_bool(hasher, default.is_some());
        }
        I::Ident(name) => {
            hasher.update(&[0x0e]);
            digest_str(hasher, name);
        }
        I::Interpolate { parts } => {
            hasher.update(&[0x0f]);
            digest_u64(hasher, parts.len() as u64);
            for part in parts {
                match part {
                    crate::ir::InterpPart::Literal(literal) => {
                        hasher.update(b"l");
                        digest_str(hasher, literal);
                    }
                    crate::ir::InterpPart::Expr(_) => {
                        hasher.update(b"e");
                    }
                }
            }
        }
        I::Binary { op, .. } => {
            hasher.update(&[0x10]);
            digest_str(hasher, op.as_str());
        }
        I::Unary { op, .. } => {
            hasher.update(&[0x11]);
            digest_str(hasher, op.as_str());
        }
        I::Constrained { constraint, .. } => {
            hasher.update(&[0x12]);
            digest_constraint(hasher, constraint);
        }
        I::Patch(op) => {
            hasher.update(&[0x13]);
            match op {
                crate::ir::PatchOp::Set { path, .. } => {
                    hasher.update(b"s");
                    digest_str(hasher, path);
                }
                crate::ir::PatchOp::Remove { path } => {
                    hasher.update(b"r");
                    digest_str(hasher, path);
                }
                crate::ir::PatchOp::Rename { from, to } => {
                    hasher.update(b"n");
                    digest_str(hasher, from);
                    digest_str(hasher, to);
                }
            }
        }
        I::SchemaField(spec) => {
            hasher.update(&[0x14]);
            digest_type_spec(hasher, &spec.typ);
            // Which slots hold a child — the children are folded in
            // in slot order, so the presence pattern says which slots
            // the digests belong to.
            for node in [
                spec.min,
                spec.max,
                spec.min_len,
                spec.max_len,
                spec.pattern,
                spec.default,
            ] {
                digest_bool(hasher, node.is_some());
            }
            if framed {
                // `min` and `max` both pointing at the same node used to
                // render identically.
                for (slot, node) in [
                    spec.min,
                    spec.max,
                    spec.min_len,
                    spec.max_len,
                    spec.pattern,
                    spec.default,
                ]
                .into_iter()
                .enumerate()
                {
                    if node.is_some() {
                        hasher.update(&[b'a' + slot as u8]);
                    }
                }
            }
            match &spec.deprecated {
                Some(text) => {
                    digest_bool(hasher, true);
                    digest_str(hasher, text);
                }
                None => digest_bool(hasher, false),
            }
        }
        I::SchemaTable { fields, closed } => {
            hasher.update(&[0x15]);
            digest_bool(hasher, *closed);
            digest_u64(hasher, fields.len() as u64);
            for (name, _) in fields {
                digest_str(hasher, name);
            }
        }
        I::SchemaArray { .. } => {
            hasher.update(&[0x16]);
        }
        I::Semantic { tag, .. } => {
            hasher.update(&[0x17]);
            digest_str(hasher, tag.as_str());
        }
        I::ContentAddressed { .. } => {
            hasher.update(&[0x18]);
        }
        I::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            hasher.update(&[0x19]);
            hasher.update(hash);
            digest_u64(hasher, *size);
            digest_bool(hasher, *tainted);
            digest_str(hasher, media_type);
            match payload {
                Some(bytes) => {
                    digest_bool(hasher, true);
                    digest_u64(hasher, bytes.len() as u64);
                }
                None => digest_bool(hasher, false),
            }
        }
    }
}

/// Feed a constraint's payload into a digest hasher, mirroring
/// `render_key_constraint`: the payload is rendered explicitly (not
/// through `Debug`, which redacts enum members and pattern text).
fn digest_constraint(hasher: &mut blake3::Hasher, constraint: &crate::ir::Constraint) {
    use crate::ir::Constraint as C;
    match constraint {
        C::MinMax { min, max } => {
            hasher.update(b"M");
            for bound in [min, max] {
                match bound {
                    Some(value) => {
                        hasher.update(b"v");
                        hasher.update(&value.to_le_bytes());
                    }
                    None => {
                        hasher.update(b"-");
                    }
                }
            }
        }
        C::Enum(items) => {
            hasher.update(b"e");
            let mut ordered: Vec<&String> = items.iter().collect();
            ordered.sort();
            digest_u64(hasher, ordered.len() as u64);
            for item in ordered {
                digest_str(hasher, item);
            }
        }
        C::Pattern(pattern) => {
            hasher.update(b"p");
            digest_str(hasher, pattern);
        }
        C::Odd => {
            hasher.update(b"o");
        }
        C::Custom(value) => {
            hasher.update(b"x");
            digest_str(hasher, value);
        }
    }
}

/// Feed a schema field's type payload into a digest hasher, mirroring
/// `render_key_type_spec`.
fn digest_type_spec(hasher: &mut blake3::Hasher, spec: &crate::ir::TypeSpec) {
    use crate::ir::TypeSpec as T;
    match spec {
        T::Enum(members) => {
            hasher.update(b"E");
            let mut ordered: Vec<&String> = members.iter().collect();
            ordered.sort();
            digest_u64(hasher, ordered.len() as u64);
            for member in ordered {
                digest_str(hasher, member);
            }
        }
        T::Table { closed } => {
            hasher.update(b"T");
            digest_bool(hasher, *closed);
        }
        other => digest_str(hasher, &format!("{other:?}")),
    }
}

/// The primary ordering key. Kept byte-identical to the pre-tie-break form:
/// images with no tied secret-bearing annotation subject keep their bytes.
/// A tied secret subject is re-ordered by the framed tie-break key, which
/// carries each secret's Blake3 digest at its position, so its bytes can
/// change (see `content_key_framed`); whether that change is a dialect
/// bump is a pending format decision (R2-INF-CANON-01 review finding #2).
fn content_key(nodes: &[crate::ir::Inode], id: NodeId, work: &mut KeyWork) -> Result<String> {
    content_key_with(nodes, id, false, work)
}

/// An injective render, used only to break ties between equal primary keys.
fn content_key_framed(
    nodes: &[crate::ir::Inode],
    id: NodeId,
    work: &mut KeyWork,
) -> Result<String> {
    content_key_with(nodes, id, true, work)
}

/// Break ties between entries whose primary keys are equal.
///
/// The primary key is not injective (a field name can contain the separators the
/// renderer uses), so ordering tied subjects by arena id would let construction
/// order leak into the canonical bytes. The framed render is injective; the id
/// then only orders subtrees that render identically, which are interchangeable.
///
/// The return value is the surviving ties: the maximal subgroups of
/// one primary-key run whose full framed keys are equal, so no content
/// component distinguishes them (rework 12 finding F2, HIGH). The
/// caller (`canonical_order`) canonicalises the annotation table over
/// those groups instead of leaving the arena-id fallback in place.
/// The return (rather than an extra parameter) keeps the function at
/// six parameters, under clippy's seven-parameter limit. (Rework 12
/// finding F1 removed the `key_index` parameter: the incoming digest
/// renders the referrer's framed key directly, so the primary-key
/// index is no longer needed here.)
fn break_key_ties(
    nodes: &[crate::ir::Inode],
    keys: &[String],
    annotation_index: &HashMap<NodeId, Vec<&Annotation>>,
    entries: &mut [(usize, NodeId)],
    total: &mut usize,
    work: &mut KeyWork,
) -> Result<Vec<Vec<NodeId>>> {
    // Rework 11 finding #1 (HIGH): the inverted annotation index
    // (expression -> the constraint annotations that reference it),
    // built lazily on the first tie group: with no ties there is no
    // incoming digest to compute and no work to spend. The values are
    // the same `&Annotation` references the per-subject index holds,
    // so building it costs one scan of the annotation list per call.
    let mut incoming: Option<HashMap<NodeId, Vec<&Annotation>>> = None;
    // Rework 12 finding F2 (HIGH): the subgroups that survive every
    // content component (equal full framed keys), reported to the
    // caller for the symmetric-group canonicalisation.
    let mut surviving: Vec<Vec<NodeId>> = Vec::new();
    let mut start = 0;
    while start < entries.len() {
        let mut end = start + 1;
        while end < entries.len() && keys[entries[end].0] == keys[entries[start].0] {
            end += 1;
        }
        if end - start > 1 {
            // Rework 12 finding F4 (MEDIUM): the incoming-index build
            // is work too -- one unit per annotation examined, charged
            // to the pass budget when the build runs (the first tie
            // group only; later groups reuse the built index, and the
            // second `break_key_ties` call rebuilds it, charging
            // again). The build is an uncharged O(annotations) scan
            // otherwise.
            if incoming.is_none() {
                let examined: usize = annotation_index.values().map(|anns| anns.len()).sum();
                work.charge(examined)?;
            }
            let incoming = incoming.get_or_insert_with(|| {
                let mut map: HashMap<NodeId, Vec<&Annotation>> = HashMap::new();
                for anns in annotation_index.values() {
                    for ann in anns {
                        if let AnnotationKind::Constraint { expr, .. } = &ann.kind {
                            map.entry(*expr).or_default().push(*ann);
                        }
                    }
                }
                map
            });
            // One render per *distinct* subject, not per annotation: a subject
            // annotated a million times is one tie, not a million renders.
            let mut seen = std::collections::HashSet::new();
            let mut framed: std::collections::HashMap<NodeId, String> =
                std::collections::HashMap::new();
            // Rework 5 finding #2 (HIGH): the annotation-edge visiting
            // set for this tie group, shared by the root signature and
            // the subtree-annotation digest walk below (and, through
            // them, by every nested expression digest). It is empty
            // between subjects: every call removes its own id on its
            // Ok return.
            let mut visiting: HashSet<NodeId> = HashSet::new();
            for entry in &entries[start..end] {
                if !seen.insert(entry.1) {
                    continue;
                }
                let mut key = content_key_framed(nodes, entry.1, work)?;
                // The render is not injective: two subjects that differ only
                // in their annotations render the same. Ordering those by
                // arena id let construction order reach the canonical bytes
                // and the hash (cross-cutting pass 1, #1). The signature adds
                // the redacted annotation multiset. Secrets need no separate
                // digest list: the framed render carries each secret's
                // Blake3 digest at its position, so two subjects that differ
                // only in which secret sits where already render differently
                // (R2-INF-CANON-01); the old sorted-digest append was
                // position-blind and is dropped.
                // Length-prefixed parts: the rendered annotation text can
                // contain any separator, so an unframed join made
                // `Intent("a|i:b")` collide with `Intent("a") + Intent("b")`
                // and the tie fell back to the arena id (pass 2, #2).
                key.push('#');
                let (parts, billable) =
                    annotation_signature(nodes, annotation_index, entry.1, work, &mut visiting, 0)?;
                for part in &parts {
                    key.push_str(&part.len().to_string());
                    key.push(':');
                    key.push_str(part);
                }
                // Rework 4 finding #1 (HIGH): the subject's OWN parts are
                // not enough -- two subjects that render identically and
                // carry the same own annotation can still differ in a
                // DESCENDANT's annotation, and the tie then fell back to
                // the arena id: two canonical, fixed-point addresses for
                // one content. The subtree-annotation digest closes the
                // key over the whole subtree -- every node's own
                // canonicalized annotation parts, folded in tree order.
                // The content is already in the key (the framed render
                // above), so the digest covers only the annotations:
                // hashing the content again as well (`digest_own` per
                // node) was evaluated and rejected -- it would charge a
                // second full content hash per tied subject and leave no
                // budget value that both encodes the reviewer's
                // two-16-MiB-strings case and refuses the pinned
                // 40-subject attack shape (see the record, section 19).
                // Only tied subjects change bytes, so this ships with
                // the #2 dialect decision. The root's parts are passed
                // in (already computed above) instead of recomputed, so
                // the digest walk charges one parts computation per
                // node, not two for the root.
                let annotation_digest = subtree_annotation_digest(
                    nodes,
                    entry.1,
                    annotation_index,
                    (parts, billable),
                    work,
                    &mut visiting,
                    0,
                )?;
                key.push('#');
                key.push_str(&crate::ir::hash_hex(&annotation_digest));
                // Rework 6 finding #2 (HIGH): the sharing-structure
                // digest closes the key over HOW the subject shares
                // its nodes. The render, the signature and the
                // annotation digest above all expand a shared child
                // once per occurrence, so without this a shared node
                // and two distinct equal nodes tied and the order fell
                // back to the arena id. The digest is computed fresh
                // per subject (its repeat positions are
                // walk-prefix dependent) and charged to the pass work
                // budget; it changes tie-break bytes for tied
                // subjects, so it ships with the pending #2 dialect
                // decision.
                let sharing_digest =
                    sharing_structure_digest(nodes, annotation_index, entry.1, work)?;
                key.push('#');
                key.push_str(&crate::ir::hash_hex(&sharing_digest));
                // Rework 11 finding #1 (HIGH): the incoming-annotation-
                // reference digest closes the key over which annotations
                // point AT the subject. The render, the signature, the
                // subtree digest and the sharing digest above all cover
                // only *outgoing* structure, so two content-equal,
                // annotation-equal nodes referenced asymmetrically by
                // other annotations tied all the way to the arena id:
                // two canonical, fixed-point addresses for one content
                // (the review's p26 shape: `Int(7)` + `Intent("E")`
                // referenced by `p` + `r` vs `q`). The digest hashes
                // the sorted (source, referring-subject framed key)
                // pairs for every constraint annotation whose
                // expression is the subject, skipping the subject's own
                // annotations (already in the signature) and skipping
                // self-references. The referring key is the framed
                // (injective) key, never an arena id and never the
                // non-injective primary key (rework 12 finding F1,
                // HIGH: the primary key folds every secret to
                // `SECRET`, so two referrers differing only in secret
                // placement shared the digest); the digest is the same
                // for both arena orders of one module. The pairs are
                // sorted, so the review's "rank" is subsumed by the
                // multiset -- each entry is one distinct referring
                // annotation, and no separate rank field is needed.
                // It is computed fresh per tied subject and charged to
                // the pass work budget; each referrer's framed key is
                // memoised per pass in `KeyWork` and charged when first
                // rendered. It changes tie-break bytes for tied
                // subjects whose incoming references differ, so it
                // ships under dialect 2 (see the record, section 32).
                // Incoming CONTENT edges are NOT covered yet (the
                // review's "generalize later"); a subject referenced
                // only by content edges can still tie to the arena id.
                let incoming_digest =
                    incoming_annotation_reference_digest(incoming, nodes, entry.1, work)?;
                key.push('#');
                key.push_str(&crate::ir::hash_hex(&incoming_digest));
                *total = total.saturating_add(key.len());
                if *total > MAX_ANNOTATION_KEY_BYTES {
                    return Err(Error::Limit {
                        kind: "annotation key bytes",
                        limit: MAX_ANNOTATION_KEY_BYTES as u64,
                    });
                }
                framed.insert(entry.1, key);
            }
            if framed.len() > 1 {
                entries[start..end]
                    .sort_by(|a, b| framed[&a.1].cmp(&framed[&b.1]).then_with(|| a.1.cmp(&b.1)));
                // Record the maximal subgroups with equal framed keys:
                // after the sort they are consecutive runs. Duplicates
                // (one node, many annotations) collapse to one member.
                // A subgroup of one distinct node is not a tie.
                let mut run_start = start;
                while run_start < end {
                    let mut run_end = run_start + 1;
                    while run_end < end
                        && framed[&entries[run_end].1] == framed[&entries[run_start].1]
                    {
                        run_end += 1;
                    }
                    let mut members: Vec<NodeId> = entries[run_start..run_end]
                        .iter()
                        .map(|entry| entry.1)
                        .collect();
                    members.sort();
                    members.dedup();
                    if members.len() > 1 {
                        surviving.push(members);
                    }
                    run_start = run_end;
                }
            }
        }
        start = end;
    }
    Ok(surviving)
}

/// The redacted annotations attached to one root, in a fixed order,
/// plus the bytes of them the caller may charge to a budget.
///
/// The annotations come from the per-pass index built once in
/// `canonical_order` (rework 3 finding #2): filtering the whole list
/// here cost O(subjects x annotations) per pass, uncharged. Two roots that
/// render identically are interchangeable only if everything
/// stored about them is equal too; the annotations are stored per node, so they
/// are part of the identity of the root. A constraint's expression is rendered
/// by content, never by id: the id is remapped by the next encode, and an
/// id-bearing signature would order the same module differently on the second
/// pass (not a fixed point).
///
/// The returned billable bytes are the part bytes EXCLUDING constraint
/// expression renders. A render is transient when the part is hashed
/// into a subtree-annotation digest, and retained -- and billed by the
/// caller through `key.len()` -- when the part is kept in a tie-break
/// key, so billing it here too charged it twice against
/// `MAX_ANNOTATION_KEY_BYTES` and refused modules whose retained keys
/// were ~32 MiB (rework 4 finding #4, LOW). Two charges do happen here,
/// and neither double-bills: each successful constraint render is
/// charged to the pass work budget (`KeyWork`, rework 5 finding #3 --
/// that is work, not retained bytes), and the retained-key cap is
/// enforced incrementally (rework 5 finding #1): before retaining each
/// part the function refuses with `infinity/limit` ("annotation key
/// bytes") when the running parts total would pass
/// `MAX_ANNOTATION_KEY_BYTES`. Without that check one node with hundreds
/// of large constraint expressions retained hundreds of megabytes of
/// parts before the caller ever saw the total. A constraint part also
/// binds the expression node's annotation digest (rework 5 finding #2,
/// HIGH): the part carries the Blake3 digest of the expression subtree's
/// annotations, computed by the explicit-stack machine below, so two
/// subjects whose expressions render identically but differ in an
/// expression node's annotations order differently instead of falling
/// back to the arena id. An annotation-edge cycle -- an expression edge
/// back onto a node whose annotation digest is already being computed
/// (`visiting`) -- is refused with `Error::Cycle`; `validate_structure`
/// rejects such cycles as well since CAND-R2-INF-DEC02-OPT-C, so this
/// guard is defence-in-depth for the digest machine, recorded in the
/// record (only tied subjects reach this path -- untied cyclic shapes
/// are refused by `prepare`'s combined-graph check, rework 8
/// finding #2).
///
/// Evaluation is iterative (rework 8 finding #1, CRITICAL): this
/// function is a thin wrapper over `run_sig_digest_machine`, an
/// explicit frame stack shared with `subtree_annotation_digest`. The
/// mutual recursion used to grow one `annotation_signature` frame plus
/// one `subtree_annotation_digest` walk frame per annotation edge --
/// ~13 KiB per level on interleaved chains, so a chain at the 128-edge
/// cap aborted a 1 MiB stack. The machine keeps every pending call in
/// heap-allocated frames instead, so the native stack stays flat at any
/// depth; the 128-edge cap remains as a work bound, enforced by the
/// same depth check at each frame's entry, and the charge, cycle-guard,
/// retained-cap and part-order semantics are unchanged.
fn annotation_signature(
    nodes: &[crate::ir::Inode],
    annotation_index: &HashMap<NodeId, Vec<&Annotation>>,
    id: NodeId,
    work: &mut KeyWork,
    visiting: &mut HashSet<NodeId>,
    depth: usize,
) -> Result<(Vec<String>, usize)> {
    match run_sig_digest_machine(
        nodes,
        annotation_index,
        work,
        visiting,
        SigDigestFrame::Sig(SigFrame::new(id, depth)),
    )? {
        SigDigestResult::Sig(result) => Ok(result),
        SigDigestResult::Digest(_) => {
            unreachable!("a signature task returns a signature, never a digest")
        }
    }
}

/// One frame of the iterative subtree-annotation digest: a node whose
/// own annotation parts are already in its hasher and whose children are
/// being folded in, in order.
struct AnnotationDigestFrame {
    id: NodeId,
    hasher: blake3::Hasher,
    children: Vec<NodeId>,
    next: usize,
}

impl AnnotationDigestFrame {
    fn new(id: NodeId, children: Vec<NodeId>, parts: &[String]) -> Self {
        let mut hasher = blake3::Hasher::new();
        // The node's own canonicalized annotation parts, already sorted
        // by `annotation_signature`: the count first, then each part
        // length-prefixed, so two different part multisets can never
        // hash alike.
        hasher.update(&(parts.len() as u64).to_le_bytes());
        for part in parts {
            hasher.update(&(part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        Self {
            id,
            hasher,
            children,
            next: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Explicit-stack machine for `annotation_signature` /
// `subtree_annotation_digest` (rework 8 finding #1, CRITICAL).
//
// The two functions used to call each other recursively: a signature
// frame for every constraint-expression edge, each holding a digest
// walk frame underneath it while the walk reached the next annotated
// child. On interleaved chains (a content edge between every two
// annotation edges) that cost ~13 KiB of native stack per level -- a
// chain at the 128-edge cap aborted a 1 MiB stack, and a 129-edge chain
// aborted instead of returning `Limit`. The machine below evaluates
// the same computation with an explicit heap-allocated frame stack
// (the pattern `subtree_digest` / `render_key_exact` already use), so
// the native stack stays flat at any depth and the cap is a work bound
// only, enforced by the same depth check at each signature frame's
// entry.
//
// The machine is depth-first, exactly like the recursion was: it
// always steps the top frame; a frame either pushes a child frame, or
// completes and delivers its result to the new top. Charge order,
// cycle-guard order, the retained-parts cap, the test-only counters
// and the depth check are all in the same places the recursive code
// had them, so the observable behaviour -- results, errors and their
// precedence -- is unchanged. A frame's `visiting` entry is removed on
// its Ok completion, as before; Err returns abort the whole ordering
// pass, so a dirty set on those paths is never observed.
// ---------------------------------------------------------------------------

/// The result a completed machine frame delivers to its parent frame.
enum SigDigestResult {
    /// An `annotation_signature` value: the node's sorted parts plus
    /// their billable bytes.
    Sig((Vec<String>, usize)),
    /// A `subtree_annotation_digest` value: the subtree's digest.
    Digest([u8; 32]),
}

/// One move a machine frame makes: push a child frame, or complete
/// with a result for the parent (or for the caller, when the stack
/// empties).
enum SigDigestStep {
    Push(SigDigestFrame),
    Done(SigDigestResult),
}

/// One frame of the machine stack: a signature evaluation or a digest
/// walk.
enum SigDigestFrame {
    Sig(SigFrame),
    Digest(AnnotationDigestTask),
}

/// A pending constraint annotation inside a signature frame: the
/// expression whose signature (then digest) the frame is waiting for,
/// plus the rendered expression the part is built from once the
/// digest arrives. The source text is NOT kept here (rework 9
/// finding #2, MEDIUM): a frame is never stepped while pending, so
/// every ancestor on a nested chain would hold a copy
/// simultaneously -- up to 128 copies of one source, charged to
/// nothing. The part is built from the source re-read from the
/// annotation index when the digest arrives
/// (`deliver_sig_digest_result`), where the frame already keeps the
/// annotation's position (`next_ann`).
struct PendingConstraint {
    expr: NodeId,
    rendered: String,
}

/// One `annotation_signature` evaluation, suspended between its own
/// annotations.
struct SigFrame {
    id: NodeId,
    depth: usize,
    parts: Vec<String>,
    billable: usize,
    retained: usize,
    /// Index of the next own annotation to process.
    next_ann: usize,
    /// The constraint annotation currently awaiting its expression
    /// signature/digest, if any. A frame is never stepped while this
    /// is set: the child frames it waits for sit on top of it.
    pending: Option<PendingConstraint>,
    /// True once the depth check passed and `id` was inserted into
    /// `visiting`.
    entered: bool,
}

impl SigFrame {
    fn new(id: NodeId, depth: usize) -> Self {
        Self {
            id,
            depth,
            parts: Vec::new(),
            billable: 0,
            retained: 0,
            next_ann: 0,
            pending: None,
            entered: false,
        }
    }

    /// Retain one part, enforcing the incremental key cap (rework 5
    /// finding #1): the check runs BEFORE the part is retained, and
    /// the test-only high-water mark is recorded after the running
    /// total grows, exactly as the recursive code did. The caller
    /// updates `billable` first (its per-kind rule differs).
    fn retain(&mut self, part: String) -> Result<()> {
        if self.retained.saturating_add(part.len()) > MAX_ANNOTATION_KEY_BYTES {
            return Err(Error::Limit {
                kind: "annotation key bytes",
                limit: MAX_ANNOTATION_KEY_BYTES as u64,
            });
        }
        self.retained = self.retained.saturating_add(part.len());
        #[cfg(test)]
        note_annotation_signature_parts_bytes(self.retained);
        #[cfg(test)]
        note_annotation_signature_part_built(part.len());
        self.parts.push(part);
        Ok(())
    }
}

/// One `subtree_annotation_digest` evaluation: the iterative content
/// walk of the recursive original, suspended while one child's
/// signature is computed by a child frame.
struct AnnotationDigestTask {
    root: NodeId,
    depth: usize,
    /// The root's already-computed signature parts, MOVED into the
    /// task (rework 10 finding #2, MEDIUM): the caller owns them
    /// (the top-level wrapper takes them by value from
    /// `break_key_ties`, the delivery arm moves them out of the
    /// completed signature result), so no copy is ever made -- and
    /// the frame is built lazily at the entry step, AFTER the
    /// cycle/memo checks, so a memo hit hashes nothing. The parts
    /// are taken out of the task when the frame is built, so the
    /// task retains no copy past entry. (No box: the task holds no
    /// frame at all now, so the rework-9 `large_enum_variant`
    /// box is gone with the field it boxed.)
    root_parts: Vec<String>,
    root_billable: usize,
    /// The walk stack (frames holding a running hasher each).
    stack: Vec<AnnotationDigestFrame>,
    /// Digests memoised within this walk, by node id.
    memo: HashMap<NodeId, [u8; 32]>,
    /// Nodes whose frames are on the walk stack (content-cycle guard).
    in_progress: HashSet<NodeId>,
    /// The child whose signature the frame is waiting for, with its
    /// content children (read once, when the child was first seen).
    /// A frame is never stepped while this is set.
    waiting_child: Option<(NodeId, Vec<NodeId>)>,
    /// True once the cycle/memo checks passed, `root` was inserted
    /// into `visiting`, the root was charged and the walk started.
    entered: bool,
}

impl AnnotationDigestTask {
    fn new(root: NodeId, depth: usize, root_parts: Vec<String>, root_billable: usize) -> Self {
        // Rework 10 finding #2 (MEDIUM): the root parts arrive
        // OWNED (moved, never copied) and are stored as-is -- no
        // hashing happens here at all. The root frame is built
        // lazily at the entry step, after the cycle/memo checks, so
        // a memo hit pays no hash (rework 9 hashed up to one key
        // cap of parts per memo hit, uncharged). A root outside
        // `nodes` is reported as `EncodeDangling` by the entry
        // step, exactly as before.
        Self {
            root,
            depth,
            root_parts,
            root_billable,
            stack: Vec::new(),
            memo: HashMap::new(),
            in_progress: HashSet::new(),
            waiting_child: None,
            entered: false,
        }
    }
}

/// Evaluate one signature-or-digest task on the explicit stack and
/// return the root frame's result. `first` decides the result type.
fn run_sig_digest_machine(
    nodes: &[crate::ir::Inode],
    annotation_index: &HashMap<NodeId, Vec<&Annotation>>,
    work: &mut KeyWork,
    visiting: &mut HashSet<NodeId>,
    first: SigDigestFrame,
) -> Result<SigDigestResult> {
    let mut stack: Vec<SigDigestFrame> = vec![first];
    loop {
        // Step the top frame. A step either pushes a child frame or
        // completes the top frame; a step never borrows the stack
        // itself, so the push/pop below cannot alias the step.
        let step = {
            let Some(top) = stack.last_mut() else {
                unreachable!("the machine stack starts non-empty and only empties by returning");
            };
            match top {
                SigDigestFrame::Sig(frame) => {
                    step_sig_frame(nodes, annotation_index, work, visiting, frame)?
                }
                SigDigestFrame::Digest(frame) => step_digest_frame(nodes, work, visiting, frame)?,
            }
        };
        match step {
            SigDigestStep::Push(child) => stack.push(child),
            SigDigestStep::Done(result) => {
                stack.pop();
                let Some(parent) = stack.last_mut() else {
                    return Ok(result);
                };
                // Deliver the result to the new top; a delivery either
                // pushes the next child frame (a digest after a
                // signature) or finishes in place, and the loop then
                // steps the parent again.
                if let Some(child) =
                    deliver_sig_digest_result(annotation_index, work, parent, result)?
                {
                    stack.push(child);
                }
            }
        }
    }
}

/// Step one signature frame: enter it (depth check, then the cycle
/// guard, then the empty-signature early return), then process its own
/// annotations in order until a constraint expression needs its
/// signature (push a child frame) or all are done (complete with the
/// sorted parts). Intent and immutable annotations are processed
/// inline; the loop only suspends on a constraint.
fn step_sig_frame(
    nodes: &[crate::ir::Inode],
    annotation_index: &HashMap<NodeId, Vec<&Annotation>>,
    work: &mut KeyWork,
    visiting: &mut HashSet<NodeId>,
    frame: &mut SigFrame,
) -> Result<SigDigestStep> {
    if !frame.entered {
        // Rework 6 finding #1 (CRITICAL): bound the annotation-edge
        // recursion. `depth` counts constraint-expression edges from the
        // tie-break subject; past the cap the call refuses instead of
        // growing the stack until it overflows. The check is first: a
        // node past the cap refuses even before the cycle guard runs.
        // The machine keeps the check at the same place -- the cap is
        // now a work bound (the stack no longer grows with depth), not
        // a stack bound, but the boundary is unchanged.
        if frame.depth > MAX_ANNOTATION_SIGNATURE_DEPTH {
            return Err(Error::Limit {
                kind: "annotation depth",
                limit: MAX_ANNOTATION_SIGNATURE_DEPTH as u64,
            });
        }
        // Rework 5 finding #2 (HIGH): the annotation-edge cycle guard.
        // `visiting` is the chain of nodes whose annotation digest is
        // being computed up the stack (this call, plus every ancestor
        // frame that reached it through a constraint expression). An
        // expression edge back onto that chain is a cycle in the
        // combined content+annotation graph -- `validate_structure`
        // rejects such cycles as well since CAND-R2-INF-DEC02-OPT-C,
        // so the encode-time policy is to refuse them with `Error::Cycle`
        // here too, as defence-in-depth for the digest machine. The id
        // is removed on the Ok completion below; Err returns abort the
        // whole ordering pass, so a dirty set on those paths is never
        // observed.
        if !visiting.insert(frame.id) {
            return Err(Error::Cycle { node: frame.id.0 });
        }
        frame.entered = true;
        // Rework 3 finding #2 (HIGH): only this subject's own
        // annotations are examined, via the per-pass index. A node with
        // no annotations has an empty signature, as before.
        if annotation_index.get(&frame.id).is_none() {
            visiting.remove(&frame.id);
            return Ok(SigDigestStep::Done(SigDigestResult::Sig((Vec::new(), 0))));
        }
    }
    // A signature frame is never stepped while it waits for a child
    // frame: the driver always steps the top frame, and a waiting
    // frame's child sits on top of it. (No debug-only assertion here:
    // the red-team battery (H2.33) scans `src/` for one, since it
    // would be compiled out in release builds.)
    let own = annotation_index
        .get(&frame.id)
        .expect("the entry step returned early for a node with no annotations");
    while frame.next_ann < own.len() {
        let annotation = own[frame.next_ann];
        #[cfg(test)]
        note_annotation_signature_scan();
        match &annotation.kind {
            AnnotationKind::Intent(text) => {
                let part = format!("i:{text}");
                frame.billable = frame.billable.saturating_add(part.len());
                frame.retain(part)?;
                frame.next_ann += 1;
            }
            AnnotationKind::Constraint { source, expr } => {
                let rendered = content_key_framed(nodes, *expr, work)?;
                // Rework 5 finding #3 (HIGH): a successful render is
                // charged to the pass work budget here, before the part
                // is retained. The render is transient when the part is
                // hashed into a subtree-annotation digest and dropped,
                // so the old "kept keys are already capped" premise
                // does not cover it. The retained bytes are still
                // billed once only, by the caller through `key.len()`
                // -- this charge is work, not retained bytes.
                work.charge(rendered.len())?;
                // Rework 10 finding #1 (HIGH): if this expression's
                // subtree-annotation digest is already memoised for
                // the pass, the expression's signature was already
                // evaluated in full -- its parts built, its depth and
                // cap proved, its cycle guard passed -- so rebuild
                // nothing: build the part inline from the memoised
                // digest (same part, same billable rule as the
                // delivery below) and continue the loop instead of
                // pushing Sig(expr). A memoised digest cannot be an
                // in-progress chain node: any path that memoised it
                // evaluated the expression's signature to completion,
                // and an expression on the current `visiting` chain
                // would have tripped the cycle guard there -- so the
                // guard is unaffected. The first evaluation proved
                // the depth/cap for ITS starting depth; a later
                // evaluation from deeper would have refused on depth
                // if rebuilt -- but that divergence is defence in
                // depth, unreachable from `prepare`: `prepare` runs
                // `check_annotation_graph` sweep 2 (a global weighted
                // longest-path over the combined graph, cap 128)
                // before `canonical_order`, so no public encode /
                // stream / merge path can present a module whose
                // longest annotation path exceeds the cap (stream and
                // merge re-encode through `encode_with` -> `prepare`;
                // the only production caller of `canonical_order` is
                // `prepare`). The memo-hit depth behaviour of
                // `canonical_order` itself is pinned directly by the
                // rework-11 unit test
                // `memoised_subtree_accepts_a_deeper_second_reference`.
                // (The old "record section 25.2 residual -- accepted"
                // phrasing is retired: section 25.2 exists in the
                // audit record, not in the repo, and it describes the
                // divergence as accepted without this unreachability
                // proof -- see the record, section 32.)
                if let Some(digest) = work.subtree_annotation_digests.get(expr).copied() {
                    let part = format!(
                        "c:{}:{}:{}:{}:{}",
                        source.len(),
                        source,
                        rendered.len(),
                        rendered,
                        crate::ir::hash_hex(&digest)
                    );
                    frame.billable = frame.billable.saturating_add(part.len() - rendered.len());
                    frame.retain(part)?;
                    frame.next_ann += 1;
                    continue;
                }
                // Rework 9 finding #2 (MEDIUM): the source is NOT
                // cloned into the pending constraint -- a frame is
                // never stepped while pending, so a clone here would
                // pin one copy per ancestor frame (up to 128), charged
                // to nothing. The source is re-read from the
                // annotation index when the digest arrives.
                frame.pending = Some(PendingConstraint {
                    expr: *expr,
                    rendered,
                });
                return Ok(SigDigestStep::Push(SigDigestFrame::Sig(SigFrame::new(
                    *expr,
                    frame.depth + 1,
                ))));
            }
            AnnotationKind::AiImmutable(flag) => {
                let part = format!("m:{flag}");
                frame.billable = frame.billable.saturating_add(part.len());
                frame.retain(part)?;
                frame.next_ann += 1;
            }
        }
    }
    frame.parts.sort();
    visiting.remove(&frame.id);
    let parts = std::mem::take(&mut frame.parts);
    Ok(SigDigestStep::Done(SigDigestResult::Sig((
        parts,
        frame.billable,
    ))))
}

/// Step one digest frame: enter it (dangling-root, cycle-guard and
/// pass-memo checks, then the root charge and the walk start), then run
/// the content walk until a new child needs its signature (push a child
/// frame) or the walk finishes (complete with the root digest). The
/// walk itself is the recursive original's iterative walk, unchanged:
/// memoised children fold straight into the parent hasher, shared
/// subtrees are reused from the pass cache, and a content cycle is
/// refused by the `in_progress` guard.
fn step_digest_frame(
    nodes: &[crate::ir::Inode],
    work: &mut KeyWork,
    visiting: &mut HashSet<NodeId>,
    frame: &mut AnnotationDigestTask,
) -> Result<SigDigestStep> {
    if !frame.entered {
        // Dangling root first (same precedence as before: the old
        // `new()` yielded no frame for a root outside `nodes`).
        let Some(root_node) = nodes.get(frame.root.index()) else {
            return Err(Error::EncodeDangling(frame.root.0));
        };
        // Rework 5 finding #2 (HIGH): the annotation-edge cycle guard
        // for this walk's root -- a node already being digested up the
        // stack is a cycle in the combined content+annotation graph,
        // refused with `Error::Cycle`. Checked before the pass-memo
        // hit: a node in progress cannot have a completed digest
        // memoised, so a hit here would be a stale reuse, not a
        // legitimate share.
        if visiting.contains(&frame.root) {
            return Err(Error::Cycle { node: frame.root.0 });
        }
        // Shared with the whole ordering pass: a subtree already
        // digested for another subject is reused, never re-walked. The
        // caller already computed the root's parts for the key, so a
        // memo hit here costs nothing extra.
        if let Some(digest) = work.subtree_annotation_digests.get(&frame.root).copied() {
            return Ok(SigDigestStep::Done(SigDigestResult::Digest(digest)));
        }
        visiting.insert(frame.root);
        frame.entered = true;
        // Charge the root's own walk before hashing it.
        work.charge(1 + frame.root_billable)?;
        frame.in_progress.insert(frame.root);
        // Rework 10 finding #2 (MEDIUM): the root frame is built
        // HERE, lazily, after the cycle/memo checks -- a memo hit
        // above returns before any part is hashed. The parts are
        // taken out of the task (moved, never copied) and hashed
        // into the frame, which is pushed onto the walk stack.
        let parts = std::mem::take(&mut frame.root_parts);
        #[cfg(test)]
        note_subtree_digest_root_frame_hashed_bytes(parts.iter().map(String::len).sum());
        frame.stack.push(AnnotationDigestFrame::new(
            frame.root,
            root_node.children(),
            &parts,
        ));
    }
    // A digest frame is never stepped while it waits for a child
    // frame: the driver always steps the top frame, and a waiting
    // frame's child sits on top of it. (No debug-only assertion here,
    // for the same red-team H2.33 reason as in `step_sig_frame`.)
    loop {
        // Short borrows only: the frame is never held across a push or
        // a pop of the stack itself.
        let next_child = {
            let top = frame
                .stack
                .last()
                .expect("the walk stack starts non-empty and only empties by returning");
            if top.next < top.children.len() {
                Some(top.children[top.next])
            } else {
                None
            }
        };
        if let Some(child) = next_child {
            {
                let top = frame
                    .stack
                    .last_mut()
                    .expect("the walk stack starts non-empty and only empties by returning");
                top.next += 1;
            }
            if let Some(digest) = frame.memo.get(&child) {
                let top = frame
                    .stack
                    .last_mut()
                    .expect("the walk stack starts non-empty and only empties by returning");
                top.hasher.update(digest);
                continue;
            }
            // Shared with the whole ordering pass: a subtree already
            // digested for another subject is reused, never re-walked.
            if let Some(digest) = work.subtree_annotation_digests.get(&child).copied() {
                let top = frame
                    .stack
                    .last_mut()
                    .expect("the walk stack starts non-empty and only empties by returning");
                top.hasher.update(&digest);
                frame.memo.insert(child, digest);
                continue;
            }
            if !frame.in_progress.insert(child) {
                return Err(Error::Cycle { node: child.0 });
            }
            let Some(node) = nodes.get(child.index()) else {
                return Err(Error::EncodeDangling(child.0));
            };
            frame.waiting_child = Some((child, node.children()));
            return Ok(SigDigestStep::Push(SigDigestFrame::Sig(SigFrame::new(
                child,
                frame.depth,
            ))));
        }
        let popped = frame
            .stack
            .pop()
            .expect("the walk stack starts non-empty and only empties by returning");
        let digest = *popped.hasher.finalize().as_bytes();
        frame.in_progress.remove(&popped.id);
        frame.memo.insert(popped.id, digest);
        // Bounded cross-walk sharing (rework 4 finding #3): share every
        // popped frame with the pass memo while it holds less than
        // `MAX_PASS_DIGEST_MEMO_BYTES` of digests; past the cap a later
        // walk re-walks the un-memoised nodes, charged to the work budget.
        if work.subtree_annotation_digests.len() < MAX_PASS_DIGEST_MEMO_ENTRIES {
            work.subtree_annotation_digests.insert(popped.id, digest);
        }
        if let Some(parent) = frame.stack.last_mut() {
            parent.hasher.update(&digest);
        } else {
            visiting.remove(&frame.root);
            return Ok(SigDigestStep::Done(SigDigestResult::Digest(digest)));
        }
    }
}

/// Deliver a completed child frame's result to its parent frame.
/// Returns the next child frame to push, if the delivery starts one
/// (a signature result starts its expression's digest walk); `None`
/// means the parent is ready to be stepped again.
/// Rework 10 finding #2 follow-up: no `nodes` parameter -- the digest
/// task is built lazily at entry now, so delivery never touches the arena.
fn deliver_sig_digest_result(
    annotation_index: &HashMap<NodeId, Vec<&Annotation>>,
    work: &mut KeyWork,
    parent: &mut SigDigestFrame,
    result: SigDigestResult,
) -> Result<Option<SigDigestFrame>> {
    match (parent, result) {
        (SigDigestFrame::Sig(sig), SigDigestResult::Sig((parts, billable))) => {
            // The parent was waiting for this expression's signature:
            // its digest walk runs next, at one annotation edge deeper.
            // The pending constraint stays in place -- its rendered
            // expression builds the part once the digest arrives, and
            // the source is re-read from the annotation index there
            // (rework 9 finding #2: the frame keeps no copy).
            let pending = sig.pending.as_ref().expect(
                "a signature frame only waits for its pending constraint's expression signature",
            );
            let expr = pending.expr;
            let depth = sig.depth + 1;
            Ok(Some(SigDigestFrame::Digest(AnnotationDigestTask::new(
                expr, depth, parts, billable,
            ))))
        }
        (SigDigestFrame::Sig(sig), SigDigestResult::Digest(digest)) => {
            // The expression's digest arrived: build the constraint
            // part, exactly as the recursive code did -- the part
            // carries the Blake3 digest of the expression subtree's
            // annotations (rework 5 finding #2), length-prefixed on
            // both attacker-controlled strings (rework 3 finding #3),
            // and only the framing, source and digest bytes are
            // billable (rework 4 finding #4: the rendered expression
            // is NOT billed here).
            let pending = sig.pending.take().expect(
                "a signature frame only waits for its pending constraint's expression digest",
            );
            // Rework 9 finding #2 (MEDIUM): the source is re-read
            // from the annotation index here, not taken from the
            // pending constraint -- the frame keeps no copy while it
            // waits (see `PendingConstraint`). `next_ann` still
            // points at this constraint: it advances only after the
            // part below is built, and the frame is never stepped
            // while it waits, so the annotation at `next_ann` IS the
            // pending one, and its expression must be the pending
            // expression.
            let own = annotation_index.get(&sig.id).expect(
                "a signature frame only waits for its pending constraint's expression digest",
            );
            let AnnotationKind::Constraint { source, expr } = &own[sig.next_ann].kind else {
                unreachable!("the pending constraint is the annotation at the frame's next_ann");
            };
            if *expr != pending.expr {
                unreachable!("the pending constraint is the annotation at the frame's next_ann");
            }
            let part = format!(
                "c:{}:{}:{}:{}:{}",
                source.len(),
                source,
                pending.rendered.len(),
                pending.rendered,
                crate::ir::hash_hex(&digest)
            );
            sig.billable = sig
                .billable
                .saturating_add(part.len() - pending.rendered.len());
            sig.retain(part)?;
            sig.next_ann += 1;
            Ok(None)
        }
        (SigDigestFrame::Digest(digest_frame), SigDigestResult::Sig((parts, billable))) => {
            // The waiting child's signature arrived: charge the walk
            // (one unit plus the annotation-part bytes hashed for it,
            // rework 4 finding #1) and push its walk frame. Content
            // edges do not grow an annotation chain: the child is
            // reached from this walk's root by content, so its own
            // expression edges are counted from the same depth the root
            // was counted from.
            let (child, children) = digest_frame
                .waiting_child
                .take()
                .expect("a digest frame only waits for one child's signature");
            work.charge(1 + billable)?;
            digest_frame
                .stack
                .push(AnnotationDigestFrame::new(child, children, &parts));
            Ok(None)
        }
        (SigDigestFrame::Digest(_), SigDigestResult::Digest(_)) => {
            unreachable!("a digest frame never spawns a digest child frame")
        }
    }
}

/// A digest of the annotations over a subtree, used to close the
/// tie-break key over descendant annotations (rework 4 finding #1,
/// HIGH).
///
/// The digest is a Blake3 tree hash: each node's digest covers the
/// length-prefixed encoding of the node's own canonicalized annotation
/// parts -- exactly the parts `annotation_signature` returns for that
/// node, including a constraint expression rendered by content -- followed
/// by the 32-byte digests of its children in order. Two subjects with
/// the same framed render and the same annotation digest therefore agree
/// on content AND on every node's annotations, and are interchangeable;
/// two that differ in any descendant's annotation digest differently
/// (up to a Blake3 collision, the same assumption the format already
/// makes for content addressing).
///
/// The digest covers ONLY the annotations, not the content: the
/// tie-break key already carries the framed content render, so hashing
/// the content again here would double the digest work for tied
/// subjects (see the call site in `break_key_ties` for the budget
/// arithmetic that rules that out). It is mode-independent: a
/// constraint's expression is always rendered framed, so no `framed`
/// flag is part of the memo key.
///
/// The walk is iterative (an explicit stack of frames holding a running
/// hasher each) and memoised by node id within the walk (the local
/// `memo`), with every popped frame shared in the pass cache
/// (`KeyWork::subtree_annotation_digests`) while the memo holds less
/// than `MAX_PASS_DIGEST_MEMO_BYTES` of digests -- the same bounded
/// cross-walk sharing as `subtree_digest` (rework 4 finding #3). Each
/// node walked is charged to the pass work budget (one unit plus the
/// annotation-part bytes hashed for it; constraint expression renders
/// are charged to the same budget by `annotation_signature`, rework 5
/// finding #3), so N tied subjects sharing one annotated subtree cannot
/// multiply the walk N times without tripping the budget.
/// The digest is closed over annotation-expression edges through the
/// parts themselves (rework 5 finding #2): every constraint part binds
/// the expression node's annotation digest, computed by the same
/// explicit-stack machine that evaluates `annotation_signature`, so an
/// expression node's own annotations -- and, recursively, annotations
/// under its expressions -- are in the key. The walk itself follows
/// content `children()` only; an annotation-edge cycle is refused with
/// `Error::Cycle` by the `visiting` guard shared with
/// `annotation_signature`.
///
/// Evaluation is iterative through the machine (rework 8 finding #1,
/// CRITICAL): this function is a thin wrapper over
/// `run_sig_digest_machine`, like `annotation_signature`. The walk
/// itself was already iterative; what changed is that the per-child
/// signature call no longer recurses -- it suspends the walk as a
/// machine frame -- so a chain that interleaves content and annotation
/// edges no longer grows the native stack one walk frame per level.
fn subtree_annotation_digest(
    nodes: &[crate::ir::Inode],
    root: NodeId,
    annotation_index: &HashMap<NodeId, Vec<&Annotation>>,
    root_sig: (Vec<String>, usize),
    work: &mut KeyWork,
    visiting: &mut HashSet<NodeId>,
    depth: usize,
) -> Result<[u8; 32]> {
    // The root's signature is one value -- the parts plus the billable
    // bytes of a single `annotation_signature` call -- so it arrives
    // as one tuple (rework 6 fix1b: the separate params plus the depth
    // bound put this function over clippy's 7-argument limit).
    let (root_parts, root_billable) = root_sig;
    // Rework 10 finding #2 (MEDIUM): the root parts are MOVED into
    // the task -- the caller (`break_key_ties`) owns them and no
    // longer needs them after this call (the key loop above already
    // consumed them), so no copy is made anywhere on this path.
    // The old rework-9 `note_subtree_digest_root_parts_copied(0)`
    // call is deleted with its vacuous counter (rework 10 finding
    // #3): the moved-ownership signature IS the no-copy property.
    match run_sig_digest_machine(
        nodes,
        annotation_index,
        work,
        visiting,
        SigDigestFrame::Digest(AnnotationDigestTask::new(
            root,
            depth,
            root_parts,
            root_billable,
        )),
    )? {
        SigDigestResult::Digest(digest) => Ok(digest),
        SigDigestResult::Sig(_) => {
            unreachable!("a digest task returns a digest, never a signature")
        }
    }
}

/// The incoming-annotation-reference digest of a subject (rework 11
/// finding #1, HIGH; rework 12 finding F1, HIGH).
///
/// The framed render, the annotation signature, the subtree-annotation
/// digest and the sharing-structure digest all expand a subject's
/// *outgoing* structure -- its content, its own annotations, its
/// descendants' annotations, and how it shares its nodes. Two nodes
/// that agree on all of those can still differ in which annotations
/// point AT them, and the tie then fell back to the arena id. This
/// digest closes that last gap for annotation references: a Blake3
/// hash of the sorted (source, referring-subject FRAMED key) pairs
/// for every constraint annotation whose expression is the subject.
/// The referring key is the framed (injective) key, never an arena id
/// and never the non-injective primary key: the primary key folds
/// every secret to the literal `SECRET`, so two referrers differing
/// only in secret placement -- or in a field name that contains a
/// render separator -- shared digest inputs, reintroducing the
/// R2-INF-CANON-01 bug on the incoming side (rework 12 finding F1).
/// The framed key is memoised per pass in `KeyWork` (`framed_key`)
/// and its render charged to the pass work budget when first
/// computed, so a ~1 MiB referrer referenced a hundred times is
/// rendered once. The pairs are sorted, so the digest is over the
/// multiset of referring annotations. A subject's own outgoing
/// annotations are skipped (they are already in its signature) and a
/// self-reference is skipped with them. Each pair is charged to the
/// pass work budget in the build loop, before it is pushed, failing
/// closed past `MAX_KEY_WORK_BYTES` -- so the built bytes, and
/// therefore the hashed bytes, stay within the budget plus one pair.
fn incoming_annotation_reference_digest(
    incoming: &HashMap<NodeId, Vec<&Annotation>>,
    nodes: &[crate::ir::Inode],
    subject: NodeId,
    work: &mut KeyWork,
) -> Result<[u8; 32]> {
    let mut refs: Vec<(&str, String)> = Vec::new();
    if let Some(annotations) = incoming.get(&subject) {
        for annotation in annotations {
            // Skip the subject's own outgoing annotations: they are
            // already in its signature, and a self-reference (`node ==
            // expr == subject`) is both self and own-outgoing.
            if annotation.node == subject {
                continue;
            }
            let AnnotationKind::Constraint { source, .. } = &annotation.kind else {
                unreachable!("the incoming index holds constraint annotations only");
            };
            // Rework 12 finding F1 (HIGH): the referrer's FRAMED key,
            // never its primary key. The primary key is non-injective
            // (every secret folds to `SECRET`; a field name can contain
            // the separators), so two referrers differing only in secret
            // placement shared this digest's inputs.
            let framed = work.framed_key(nodes, annotation.node)?;
            // CAND-CANON01-RW12-F1 (CRITICAL): charge BEFORE pushing
            // the pair. The F4 charge used to sit only in the hashing
            // loop below, after `refs.sort()`, so the full vector was
            // materialised -- one framed-key clone per pair -- before
            // any charge fired: 10,000 constraints on a ~900 KiB
            // referrer materialised ~9 GiB, and Rust aborts on
            // allocation failure. The charge is the pair's bytes
            // (source + key + 16); the pair that would exceed the
            // budget is never pushed, so the built bytes stay within
            // the budget plus one pair.
            let pair = source.len().saturating_add(framed.len()).saturating_add(16);
            work.charge(pair)?;
            #[cfg(test)]
            note_incoming_digest_built_bytes(pair);
            refs.push((source.as_str(), framed));
        }
    }
    // Sort by (source, referring key): the digest is over the multiset
    // of referring annotations, so it is the same for both arena orders
    // of one module. The pairs are unique within one subject (the
    // annotation list is deduped), so no separate rank field is needed.
    refs.sort();
    let mut hasher = blake3::Hasher::new();
    for (source, key) in &refs {
        // Length-prefixed framing, the same convention as the signature
        // parts: an unframed join would let two different (source, key)
        // pairs collide (pass 2, #2).
        // The lengths are framed as u64, never `usize`: a `usize`
        // prefix is 4 bytes on i686/wasm32 and 8 on x86_64, so tied
        // subjects would sort differently across targets and one
        // module would get two canonical addresses
        // (CAND-CANON01-RW12-F1-R1, HIGH; layout.md section 1.3
        // requires the hash to be stable across machines). The u64
        // form matches the signature-parts framing in
        // `AnnotationDigestFrame::new` and is byte-identical to the
        // old form on 64-bit; it only aligns 32-bit to the
        // normative width.
        // Rework 12 finding F4 (MEDIUM), as moved by CAND-CANON01-
        // RW12-F1 (CRITICAL): the charge used to sit here, before
        // hashing each pair -- but the vector was already fully
        // materialised by then, so the charge bounded the hashing and
        // not the build. The charge now fires in the build loop above,
        // before each pair is pushed, so a pair is hashed only if it
        // was already charged; the hashed bytes stay within the budget
        // plus one pair.
        hasher.update(&(source.len() as u64).to_le_bytes());
        hasher.update(source.as_bytes());
        hasher.update(&(key.len() as u64).to_le_bytes());
        hasher.update(key.as_bytes());
        #[cfg(test)]
        note_incoming_digest_hashed_bytes(
            source.len().saturating_add(key.len()).saturating_add(16),
        );
    }
    Ok(*hasher.finalize().as_bytes())
}

/// The sharing-structure digest of a subject's combined graph
/// (rework 6 finding #2, HIGH).
///
/// The framed render, the annotation signature and the
/// subtree-annotation digest all expand a shared child once per
/// occurrence, so a shared node and two distinct equal nodes hash
/// identically -- `Array[W, W]` and `Array[P, Q]` with W/P/Q all
/// `Int(1)` tied, and the tie fell back to the arena id, so two arena
/// orders of one content encoded to different bytes (the
/// `bf815d15...` vs `cdf8e1e8...` hashes). This digest folds the
/// sharing structure into the tie key: an iterative pre-order walk
/// over the subject's combined graph (content children in order, then
/// annotation-expression edges sorted by framed subtree digest),
/// emitting per occurrence the node's framed subtree digest, a
/// first-visit / repeat marker, and the position of the node's FIRST
/// visit -- so a repeat names which node it repeats, and two subjects
/// that differ only in which node repeats where digest differently.
/// First-visit-only expansion, so the walk terminates even on cycles;
/// the per-occurrence digest comes from the pass memo
/// (`subtree_digest`, framed), never re-walked. Each visit charges 1
/// to the pass work budget. The digest is walk-prefix dependent by
/// construction (a repeat's first-visit position depends on what the
/// walk saw before it), so it is computed fresh per subject and never
/// memoised across walks.
///
/// Residual (rework 6, follow-up): two annotation expressions of one
/// node with the SAME subtree digest but different sharing structure
/// keep annotation-list order, which is arena-dependent; sorting by
/// digest alone cannot order them. The reported shapes carry no
/// expression edges, so this does not affect them.
fn sharing_structure_digest(
    nodes: &[crate::ir::Inode],
    annotation_index: &HashMap<NodeId, Vec<&Annotation>>,
    root: NodeId,
    work: &mut KeyWork,
) -> Result<[u8; 32]> {
    if nodes.get(root.index()).is_none() {
        return Err(Error::EncodeDangling(root.0));
    }
    let mut hasher = blake3::Hasher::new();
    let mut first_pos: HashMap<NodeId, u64> = HashMap::new();
    let mut position: u64 = 0;
    let mut stack: Vec<NodeId> = vec![root];
    while let Some(id) = stack.pop() {
        // Charge the visit: one unit per occurrence, first or repeat.
        work.charge(1)?;
        let digest = subtree_digest(nodes, id, true, work)?;
        let is_first = !first_pos.contains_key(&id);
        if is_first {
            first_pos.insert(id, position);
        }
        let first = first_pos[&id];
        if is_first {
            hasher.update(&[0x01]);
        } else {
            hasher.update(&[0x00]);
        }
        hasher.update(&first.to_le_bytes());
        hasher.update(&digest);
        if is_first {
            // Expand once: the annotation-expression edges, sorted by
            // their framed subtree digest (arena-independent; equal
            // digests keep annotation-list order -- see the residual
            // above), then the content children in order. Pushed
            // reversed so they pop in order, children first.
            let mut expr_digests: Vec<(NodeId, [u8; 32])> = Vec::new();
            if let Some(anns) = annotation_index.get(&id) {
                for ann in anns {
                    if let AnnotationKind::Constraint { expr, .. } = &ann.kind {
                        expr_digests.push((*expr, subtree_digest(nodes, *expr, true, work)?));
                    }
                }
            }
            expr_digests.sort_by_key(|(_, digest)| *digest);
            for (expr, _) in expr_digests.into_iter().rev() {
                stack.push(expr);
            }
            for child in nodes[id.index()].children().into_iter().rev() {
                stack.push(child);
            }
        }
        position = position.saturating_add(1);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Deterministic pre-order numbering over the reachable graph.
///
/// The roots are the module root, the bindings in name order, and the annotation
/// subjects and constraint expressions in content order. Ordering any of them by
/// numeric id (or by the order they were added) would let arena construction and
/// `annotate` call order leak into the canonical bytes: two modules with the same
/// content would hash differently. All of the ordering keys share one pass
/// memo and work budget (`KeyWork`): a secret or subtree shared by many
/// tied subjects is hashed once per pass, and the work the pass does is
/// charged once against the pass budget (R2-INF-CANON-01 re-review #1).
/// The annotation list is deduped here (rework 5 finding #5): the dedup
/// contract used to live only in `prepare`, so any other caller handing
/// in duplicates changed tie-break signatures and the selected order for
/// the same content.
/// Maximum joint permutations the symmetric-group canonicalisation
/// enumerates (rework 12 finding F2, HIGH): the product of the
/// factorials of the surviving tie groups. Past it the encode fails
/// closed with `infinity/encode` rather than ordering by arena id.
/// 4096 covers twelve independent pairs (2^12) or one group of 7
/// (7! = 5040 is past it, so a single group of 7 fails closed -- the
/// bound is on the JOINT product, and a 7-group is 5040 on its own).
const MAX_TIE_CANONICALISATION_PERMUTATIONS: usize = 4096;

/// Maximum candidate search work, in (nodes + annotations) per
/// candidate, before the canonicalisation fails closed. The walk is
/// O(nodes) and the table build O(annotations log annotations) per
/// candidate; this bound keeps a pathological module from spending
/// minutes in the search.
const MAX_TIE_CANONICALISATION_WORK: usize = 256 << 20;

/// All permutations of a tie group's members, in lexicographic order
/// (members must already be sorted). Used to enumerate the symmetric
/// group of one tied group.
fn all_permutations(members: &[NodeId]) -> Vec<Vec<NodeId>> {
    fn next_permutation(values: &mut [NodeId]) -> bool {
        if values.len() < 2 {
            return false;
        }
        let mut i = values.len() - 2;
        loop {
            if values[i] < values[i + 1] {
                break;
            }
            if i == 0 {
                return false;
            }
            i -= 1;
        }
        let mut j = values.len() - 1;
        while values[j] <= values[i] {
            j -= 1;
        }
        values.swap(i, j);
        values[i + 1..].reverse();
        true
    }
    let mut result = Vec::new();
    let mut current: Vec<NodeId> = members.to_vec();
    loop {
        result.push(current.clone());
        if !next_permutation(&mut current) {
            break;
        }
    }
    result
}

/// Merge surviving-tie groups that share a member into the true
/// symmetric groups (rework 12 finding F2, HIGH): a node can be tied
/// in the subjects call and in the expressions call with different
/// member sets, but the permutation must be one assignment for the
/// node, so overlapping groups are one group. Singletons are not
/// ties. The result is sorted by first member, so the enumeration
/// order is deterministic.
fn merge_tie_groups(mut groups: Vec<Vec<NodeId>>) -> Vec<Vec<NodeId>> {
    let mut norm: Vec<Vec<NodeId>> = Vec::new();
    for mut group in groups.drain(..) {
        group.sort();
        group.dedup();
        if group.len() > 1 {
            norm.push(group);
        }
    }
    let mut merged: Vec<Vec<NodeId>> = Vec::new();
    for group in norm {
        let mut acc = group;
        let mut rest: Vec<Vec<NodeId>> = Vec::new();
        for other in merged.drain(..) {
            if other.iter().any(|node| acc.contains(node)) {
                acc.extend(other);
            } else {
                rest.push(other);
            }
        }
        acc.sort();
        acc.dedup();
        rest.push(acc);
        merged = rest;
    }
    merged.sort_by(|a, b| a[0].cmp(&b[0]));
    merged
}

/// Iterative pre-order walk from the roots (moved out of
/// `canonical_order` so the tie canonicalisation can re-walk each
/// candidate): push children reversed so the first child is visited
/// first; each node is visited once, at its first root.
fn preorder_walk(nodes: &[Inode], roots: &[NodeId]) -> Result<Vec<NodeId>> {
    let mut order = Vec::with_capacity(nodes.len());
    let mut seen = vec![false; nodes.len()];
    for root in roots {
        if root.index() >= nodes.len() {
            return Err(Error::EncodeDangling(root.0));
        }
        let mut stack = vec![*root];
        while let Some(id) = stack.pop() {
            if seen[id.index()] {
                continue;
            }
            seen[id.index()] = true;
            order.push(id);
            let children = nodes[id.index()].children();
            for child in children.into_iter().rev() {
                if child.index() >= nodes.len() {
                    return Err(Error::EncodeDangling(child.0));
                }
                if !seen[child.index()] {
                    stack.push(child);
                }
            }
        }
    }
    Ok(order)
}

/// Distinct nodes per primary-key run, in current order, with each
/// node's entry count. The entries list is sorted by (key, id), so a
/// run is a maximal run of equal keys and entries for one node (one
/// per annotation on it) are identical, consecutive pairs.
fn distinct_runs(entries: &[(usize, NodeId)], keys: &[String]) -> Vec<Vec<(usize, NodeId, usize)>> {
    let mut runs: Vec<Vec<(usize, NodeId, usize)>> = Vec::new();
    let mut i = 0;
    while i < entries.len() {
        let mut j = i + 1;
        while j < entries.len() && keys[entries[j].0] == keys[entries[i].0] {
            j += 1;
        }
        let mut distinct: Vec<(usize, NodeId, usize)> = Vec::new();
        for (key_idx, node) in &entries[i..j] {
            if let Some(last) = distinct.last_mut() {
                if last.1 == *node {
                    last.2 += 1;
                    continue;
                }
            }
            distinct.push((*key_idx, *node, 1));
        }
        runs.push(distinct);
        i = j;
    }
    runs
}

/// Reorder each run's distinct nodes by the groups' permutations:
/// the members of one group keep their run slots, but which member
/// sits in which slot follows that group's permutation. Groups are
/// disjoint (merged), so applying them in turn cannot disturb an
/// earlier group's assignment.
fn apply_perms_to_runs(
    runs: &mut [Vec<(usize, NodeId, usize)>],
    group_perms: &[Vec<NodeId>],
    groups: &[Vec<NodeId>],
) {
    for run in runs.iter_mut() {
        for (group, perm) in groups.iter().zip(group_perms.iter()) {
            let slots: Vec<usize> = run
                .iter()
                .enumerate()
                .filter(|(_, (_, node, _))| group.contains(node))
                .map(|(index, _)| index)
                .collect();
            if slots.is_empty() {
                continue;
            }
            let present: Vec<NodeId> = perm
                .iter()
                .copied()
                .filter(|node| run.iter().any(|(_, n, _)| n == node))
                .collect();
            debug_assert_eq!(slots.len(), present.len());
            for (slot, node) in slots.into_iter().zip(present) {
                run[slot].1 = node;
            }
        }
    }
}

/// Rebuild the (key_idx, node) entry list from distinct runs: each
/// distinct node emits its identical entries, count times, in run
/// order.
fn rebuild_entries(runs: &[Vec<(usize, NodeId, usize)>]) -> Vec<(usize, NodeId)> {
    let mut entries = Vec::new();
    for run in runs {
        for (key_idx, node, count) in run {
            for _ in 0..*count {
                entries.push((*key_idx, *node));
            }
        }
    }
    entries
}

/// The prepared annotation table as sorted rows in canonical
/// coordinates, mirroring `sorted_annotations` exactly: (remapped
/// subject node, kind rank, text, remapped expression). The rows are
/// what the encoder stores, so the lexicographically smallest row
/// list is the canonical table.
fn annotation_table_rows<'a>(
    annotations: &'a [Annotation],
    position: &[u32],
) -> Vec<(u32, u8, &'a str, u32)> {
    let mut rows: Vec<(u32, u8, &str, u32)> = annotations
        .iter()
        .map(|annotation| {
            let node_pos = position[annotation.node.index()];
            let (rank, text, expr_pos) = match &annotation.kind {
                AnnotationKind::Intent(text) => (0u8, text.as_str(), 0u32),
                AnnotationKind::Constraint { source, expr } => {
                    (1u8, source.as_str(), position[expr.index()])
                }
                AnnotationKind::AiImmutable(flag) => (2u8, "", u32::from(*flag)),
            };
            (node_pos, rank, text, expr_pos)
        })
        .collect();
    rows.sort();
    rows
}

/// The canonical node order with surviving annotation ties resolved
/// (rework 12 finding F2, HIGH).
///
/// `break_key_ties` leaves subjects that are identical in framed
/// render, own annotations, descendant annotations,
/// annotation-expression annotations, sharing structure AND incoming
/// annotation references ordered by arena id. Those subjects are
/// interchangeable as content, but the annotation table records
/// which tied subject each annotation points at, so the arena order
/// reached the bytes (the review's p28 shape: two `Array[root]`
/// referrers and two `Int(7)` referents, both pairs tied, the two
/// builds recording opposite pairings). This function canonicalises
/// the table over the symmetric group instead: it enumerates the
/// joint permutations of the surviving tie groups, re-walks the
/// pre-order for each, builds the sorted annotation table, and keeps
/// the lexicographically smallest one. The candidate set is
/// arena-independent (the groups are content-defined, the slots are
/// fixed), so both arena orders of one module pick the same table;
/// when two candidates tie on the table their images are identical
/// (the node table is invariant under permuting content-identical
/// blocks), so the first minimum is unambiguous. The search runs
/// only when a tie group is actually the expression of an annotation
/// -- a surviving tie with no recorded pairing cannot move the table,
/// so the plain walk is kept (the fast path, and the only path most
/// modules take). Past the permutation or work bound the encode fails
/// closed with `infinity/encode` rather than ordering by arena id.
fn canonical_order_with_tie_canonicalisation(
    nodes: &[Inode],
    annotations: &[Annotation],
    keys: &[String],
    mut roots: Vec<NodeId>,
    subjects: Vec<(usize, NodeId)>,
    exprs: Vec<(usize, NodeId)>,
    surviving: Vec<Vec<NodeId>>,
) -> Result<Vec<NodeId>> {
    let groups = merge_tie_groups(surviving);
    let paired = if groups.is_empty() {
        false
    } else {
        let tied: HashSet<NodeId> = groups.iter().flatten().copied().collect();
        annotations.iter().any(|annotation| {
            matches!(&annotation.kind, AnnotationKind::Constraint { expr, .. } if tied.contains(expr))
        })
    };
    if !paired {
        roots.extend(subjects.into_iter().map(|(_, id)| id));
        roots.extend(exprs.into_iter().map(|(_, id)| id));
        return preorder_walk(nodes, &roots);
    }
    // Count the joint permutations; fail closed past the bound (and
    // on arithmetic overflow, which is the same condition at scale).
    // The count is checked BEFORE any enumeration: a group of 10 has
    // 10! = 3,628,800 permutations, and materialising them all before
    // the bound check would spend hundreds of megabytes and seconds
    // on a module the bound refuses anyway -- the same
    // charge-before-work class as rework 12 finding F4. Count the
    // factorial first, check the joint bound, and only then enumerate.
    let bound =
        || Error::Encode("surviving annotation tie exceeds the canonicalisation search bound");
    let mut total_perms: usize = 1;
    let mut per_group: Vec<Vec<Vec<NodeId>>> = Vec::new();
    for group in &groups {
        let mut factorial: usize = 1;
        for n in 2..=group.len() {
            factorial = factorial.checked_mul(n).ok_or_else(&bound)?;
        }
        total_perms = total_perms.checked_mul(factorial).ok_or_else(&bound)?;
        if total_perms > MAX_TIE_CANONICALISATION_PERMUTATIONS {
            return Err(bound());
        }
        per_group.push(all_permutations(group));
    }
    let work_units = total_perms.saturating_mul(nodes.len().saturating_add(annotations.len()));
    if work_units > MAX_TIE_CANONICALISATION_WORK {
        return Err(bound());
    }
    let subject_runs = distinct_runs(&subjects, keys);
    let expr_runs = distinct_runs(&exprs, keys);
    let mut best_rows: Option<Vec<(u32, u8, &str, u32)>> = None;
    let mut best_order: Option<Vec<NodeId>> = None;
    let mut odometer = vec![0usize; groups.len()];
    loop {
        let group_perms: Vec<Vec<NodeId>> = odometer
            .iter()
            .enumerate()
            .map(|(group, &index)| per_group[group][index].clone())
            .collect();
        let mut s_runs = subject_runs.clone();
        let mut e_runs = expr_runs.clone();
        apply_perms_to_runs(&mut s_runs, &group_perms, &groups);
        apply_perms_to_runs(&mut e_runs, &group_perms, &groups);
        let mut candidate_roots = roots.clone();
        candidate_roots.extend(rebuild_entries(&s_runs).into_iter().map(|(_, id)| id));
        candidate_roots.extend(rebuild_entries(&e_runs).into_iter().map(|(_, id)| id));
        let order = preorder_walk(nodes, &candidate_roots)?;
        let mut position = vec![u32::MAX; nodes.len()];
        for (index, id) in order.iter().enumerate() {
            position[id.index()] = index as u32;
        }
        let rows = annotation_table_rows(annotations, &position);
        let better = match &best_rows {
            None => true,
            Some(best) => rows < *best,
        };
        if better {
            best_rows = Some(rows);
            best_order = Some(order);
        }
        // Advance the odometer; stop when it wraps past the last group.
        let mut carry = 0;
        while carry < groups.len() {
            odometer[carry] += 1;
            if odometer[carry] < per_group[carry].len() {
                break;
            }
            odometer[carry] = 0;
            carry += 1;
        }
        if carry >= groups.len() {
            break;
        }
    }
    Ok(best_order.expect("the odometer visits at least one candidate"))
}

fn canonical_order(
    nodes: &[Inode],
    module: &InfinityModule,
    annotations: &[Annotation],
) -> Result<Vec<NodeId>> {
    // Rework 5 finding #5 (LOW): dedup the annotation list here, so the
    // dedup contract is enforced by `canonical_order` itself and not
    // only by its one caller (`prepare` dedups before calling). A
    // duplicate annotation would otherwise appear twice in `subjects`
    // and in the annotation index, shifting the later parts by one
    // position in the tie-break key and flipping the order of tied
    // subjects for the same content. The dedup is the same sort+dedup
    // `prepare` applies, so the two callers agree; `prepare`'s pre-dedup
    // is now idempotent.
    let annotations = sorted_annotations(annotations.to_vec(), &HashMap::new());
    let annotations = annotations.as_slice();
    let mut roots: Vec<NodeId> = Vec::new();
    if let Some(root) = module.root() {
        roots.push(root);
    }
    let mut bindings: Vec<&(String, NodeId)> = module.bindings().iter().collect();
    bindings.sort_by(|a, b| a.0.cmp(&b.0));
    roots.extend(bindings.into_iter().map(|(_, id)| *id));
    // An annotation subject may be a node nothing else reaches, so its position
    // in the annotation list is the only thing that could order it. Order by the
    // subtree's content instead; equal keys mean interchangeable subtrees.
    // One shared memo + work budget for the whole ordering pass: the
    // framed secret digests and subtree digests are computed once per
    // pass, and the work every key costs is charged once against the
    // pass budget (R2-INF-CANON-01 re-review #1).
    let mut work = KeyWork::new();
    // Rework 3 finding #2 (HIGH): annotations indexed by subject node
    // ONCE per ordering pass. `annotation_signature` used to filter the
    // entire annotation list once per distinct tied subject -- N subjects
    // x N annotations is N^2 examinations, none of it charged to the
    // pass work budget (measured: 4k = 128 ms, 32k = 6.79 s, exact N^2).
    // Building the index costs O(annotations) once; each signature then
    // reads only its own subject's annotations.
    let mut annotation_index: HashMap<NodeId, Vec<&Annotation>> = HashMap::new();
    for annotation in annotations {
        annotation_index
            .entry(annotation.node)
            .or_default()
            .push(annotation);
    }
    let mut keys: Vec<String> = Vec::new();
    let mut index: HashMap<NodeId, usize> = HashMap::new();
    let mut total = 0usize;
    let mut subjects: Vec<(usize, NodeId)> = annotations
        .iter()
        .map(|annotation| {
            Ok((
                key_index(
                    nodes,
                    annotation.node,
                    &mut keys,
                    &mut index,
                    &mut total,
                    &mut work,
                )?,
                annotation.node,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    // Same order as sorting the `(key, id)` pairs: key bytes, then the id.
    subjects.sort_by(|a, b| keys[a.0].cmp(&keys[b.0]).then_with(|| a.1.cmp(&b.1)));
    // Rework 12 finding F2 (HIGH): the surviving ties of both calls
    // are canonicalised together below; the arena-id fallback inside
    // `break_key_ties` only orders the entries within one call.
    let mut surviving: Vec<Vec<NodeId>> = Vec::new();
    surviving.extend(break_key_ties(
        nodes,
        &keys,
        &annotation_index,
        &mut subjects,
        &mut total,
        &mut work,
    )?);
    let mut exprs: Vec<(usize, NodeId)> = annotations
        .iter()
        .filter_map(|annotation| match &annotation.kind {
            AnnotationKind::Constraint { expr, .. } => Some(*expr),
            _ => None,
        })
        .map(|expr| {
            Ok((
                key_index(nodes, expr, &mut keys, &mut index, &mut total, &mut work)?,
                expr,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    exprs.sort_by(|a, b| keys[a.0].cmp(&keys[b.0]).then_with(|| a.1.cmp(&b.1)));
    // Rework 10 finding #1 (HIGH): one entry per *distinct*
    // expression, not per constraint annotation -- a shared expression
    // appears once per tied subject that references it, so without
    // this the group has many entries but one distinct node,
    // `break_key_ties` evaluates it as a root, and its annotation
    // parts are rebuilt a second time (measured: three tied subjects
    // on a 32 MiB shared Intent built 67.1 MiB of parts instead of
    // 33.5 MiB). The dedup cannot change canonical bytes: the
    // pre-order walk below visits each node once either way, and the
    // first-visit order is unchanged.
    exprs.dedup();
    surviving.extend(break_key_ties(
        nodes,
        &keys,
        &annotation_index,
        &mut exprs,
        &mut total,
        &mut work,
    )?);
    // Rework 12 finding F2 (HIGH): subjects that survive every content
    // component are canonicalised over the symmetric group (or the
    // encode fails closed past the search bound) instead of falling
    // back to arena id -- see `canonical_order_with_tie_canonicalisation`.
    let order = canonical_order_with_tie_canonicalisation(
        nodes,
        annotations,
        &keys,
        roots,
        subjects,
        exprs,
        surviving,
    )?;
    Ok(order)
}

fn type_payload(
    spec: &SchemaFieldSpec,
    strings: &HashMap<String, u32>,
) -> Result<(u32, Vec<(u32, u32)>)> {
    let lookup = |text: &str| -> Result<u32> {
        strings
            .get(text)
            .copied()
            .ok_or(Error::Encode("schema type references an uninterned string"))
    };
    let mut aux = Vec::new();
    match &spec.typ {
        TypeSpec::Enum(items) => {
            if items.is_empty() {
                return Err(Error::Encode("enum type without members"));
            }
            // An enum is a set of members: sort before interning so two modules
            // that differ only in member order produce one type table (and one
            // content hash). The IR keeps the author's order; the canonical form
            // does not.
            let mut ordered: Vec<&String> = items.iter().collect();
            ordered.sort();
            for item in ordered {
                aux.push((crate::layout::AUX_TYPE_ENUM_ITEM, lookup(item)?));
            }
        }
        TypeSpec::Table { closed } => {
            aux.push((crate::layout::AUX_TYPE_TABLE, u32::from(*closed)));
        }
        _ => {}
    }
    Ok((spec.typ.code(), aux))
}

fn type_from_prepared(code: u32, aux: &[(u32, u32)], strings: &[String]) -> Result<TypeSpec> {
    let string = |id: u32| -> Result<String> {
        strings
            .get(id as usize)
            .cloned()
            .ok_or(Error::StringRef(id))
    };
    let spec = match code {
        0 => TypeSpec::Null,
        1 => TypeSpec::Bool,
        2 => TypeSpec::Int,
        3 => TypeSpec::Float,
        4 => TypeSpec::String,
        5 => TypeSpec::Duration,
        6 => TypeSpec::Bytes,
        7 => {
            let closed = aux
                .iter()
                .find(|(tag, _)| *tag == crate::layout::AUX_TYPE_TABLE)
                .map(|(_, value)| *value != 0)
                .unwrap_or(false);
            TypeSpec::Table { closed }
        }
        8 => {
            let mut items = Vec::new();
            for (tag, value) in aux {
                if *tag == crate::layout::AUX_TYPE_ENUM_ITEM {
                    items.push(string(*value)?);
                }
            }
            TypeSpec::Enum(items)
        }
        9 => TypeSpec::Secret,
        10 => TypeSpec::Any,
        11 => TypeSpec::Blob,
        _ => return Err(Error::Encode("unknown type discriminant")),
    };
    Ok(spec)
}

/// Sort key rank of an annotation kind (Intent < Constraint < AiImmutable),
/// shared by `sorted_annotations` and the R2-INF-ENC-06 refusal in `prepare`.
fn annotation_kind_rank(annotation: &Annotation) -> u8 {
    match &annotation.kind {
        AnnotationKind::Intent(_) => 0,
        AnnotationKind::Constraint { .. } => 1,
        AnnotationKind::AiImmutable(_) => 2,
    }
}

/// Sort text of an annotation (the Intent text, the Constraint source, or ""
/// for AiImmutable), shared by `sorted_annotations` and the R2-INF-ENC-06
/// refusal in `prepare`.
fn annotation_sort_text(annotation: &Annotation) -> &str {
    match &annotation.kind {
        AnnotationKind::Intent(text) => text.as_str(),
        AnnotationKind::Constraint { source, .. } => source.as_str(),
        AnnotationKind::AiImmutable(_) => "",
    }
}

/// Sort expression of an annotation (the Constraint expr, the AiImmutable
/// flag as 0/1, or 0 for Intent), shared by `sorted_annotations` and the
/// R2-INF-ENC-06 refusal in `prepare`.
fn annotation_sort_expr(annotation: &Annotation) -> u32 {
    match &annotation.kind {
        AnnotationKind::Constraint { expr, .. } => expr.0,
        AnnotationKind::AiImmutable(flag) => u32::from(*flag),
        AnnotationKind::Intent(_) => 0,
    }
}

/// Sort annotations into canonical order: by node, then kind rank, then text,
/// then expression. This is the sort half of `sorted_annotations`, shared so
/// `prepare` can inspect the sorted pre-dedup list for the R2-INF-ENC-06
/// and R2-INF-ENC-07 refusals before dedup runs.
fn sort_annotations(annotations: &mut [Annotation]) {
    annotations.sort_by(|a, b| {
        a.node
            .0
            .cmp(&b.node.0)
            .then_with(|| annotation_kind_rank(a).cmp(&annotation_kind_rank(b)))
            .then_with(|| annotation_sort_text(a).cmp(annotation_sort_text(b)))
            .then_with(|| annotation_sort_expr(a).cmp(&annotation_sort_expr(b)))
    });
}

/// The `sorted_annotations` dedup predicate, shared so `prepare` can refuse
/// the exact pairs it would drop (R2-INF-ENC-06, R2-INF-ENC-07): two
/// annotations on one node are duplicates when their kind payloads are
/// equal (Intent text, Constraint source + expr, AiImmutable flag).
fn annotations_are_duplicates(a: &Annotation, b: &Annotation) -> bool {
    a.node == b.node
        && match (&a.kind, &b.kind) {
            (AnnotationKind::Intent(x), AnnotationKind::Intent(y)) => x == y,
            (
                AnnotationKind::Constraint {
                    source: s1,
                    expr: e1,
                },
                AnnotationKind::Constraint {
                    source: s2,
                    expr: e2,
                },
            ) => s1 == s2 && e1 == e2,
            (AnnotationKind::AiImmutable(x), AnnotationKind::AiImmutable(y)) => x == y,
            _ => false,
        }
}

/// Refuse when redaction maps two annotations on one node onto one
/// (R2-INF-ENC-06). `sorted_provenance` refuses the same shape for
/// provenance keys, because the validator refuses duplicate keys;
/// annotations got the silent treatment instead: `sorted_annotations`
/// deduped the pair away and `encode()` returned `Ok` with one annotation
/// lost. The input MUST already be sorted (see `sort_annotations`): equal
/// annotations are adjacent there, so one `windows(2)` pass finds every
/// pair the dedup below would silently drop. The collision is detected on
/// the exact values that will be stored (post-redaction), so no
/// representable module is refused and no unrepresentable module is
/// silently truncated.
///
/// `Error::Encode` carries only a `&'static str`, so the refusal names the
/// colliding KIND (one static message per kind) and the single-node
/// collision, not the numeric node id; the caller holds the module and the
/// original texts, so it can locate the pair by kind. A numeric node id in
/// the error would need a new `Error` variant -- a wire-contract change --
/// which is a coordinator decision, not part of this fix.
fn refuse_redacted_annotation_collisions(annotations: &[Annotation]) -> Result<()> {
    for window in annotations.windows(2) {
        if annotations_are_duplicates(&window[0], &window[1]) {
            return Err(Error::Encode(match &window[0].kind {
                AnnotationKind::Intent(_) => {
                    "Intent annotations on one node collide after redaction; use distinct texts"
                }
                AnnotationKind::Constraint { .. } => {
                    "Constraint annotations on one node collide after redaction; use distinct sources"
                }
                AnnotationKind::AiImmutable(_) => {
                    "AiImmutable annotations on one node collide after redaction"
                }
            }));
        }
    }
    Ok(())
}

/// Refuse exact-duplicate annotations on one node (R2-INF-ENC-07).
/// `sorted_annotations` deduped the pair away and `encode()` returned `Ok`
/// with one annotation lost -- silent loss of user metadata with no secret
/// precondition at all; only a caller that annotates the same node twice
/// with the same kind is needed (a loop, a builder re-applying defaults,
/// idempotent retries, merged configs). The validator could never have
/// stored both (it requires strictly increasing `(node, kind, a, b)`
/// tuples), so the encoder must either refuse or preserve -- it does
/// neither. The input MUST already be sorted (see `sort_annotations`):
/// equal annotations are adjacent there, so one `windows(2)` pass finds
/// every pair the dedup below would silently drop. The refusal names the
/// KIND (one static message per kind) and the single-node duplication;
/// `Error::Encode` carries only a `&'static str`, so the numeric node id
/// cannot be embedded -- the same limit the R2-INF-ENC-06 refusal
/// records, and the caller holds the module and can locate the pair by
/// kind. Do NOT move this refusal into `sorted_annotations`: it has three
/// other call sites, and a refusal there would fire outside the encode
/// path. Do NOT place the primary refusal in `validate_structure`: the
/// :706 site is where the drop happens, and it fires before any redaction
/// budget is spent.
fn refuse_duplicate_annotations(annotations: &[Annotation]) -> Result<()> {
    for window in annotations.windows(2) {
        if annotations_are_duplicates(&window[0], &window[1]) {
            return Err(Error::Encode(match &window[0].kind {
                AnnotationKind::Intent(_) => {
                    "Intent annotations on one node are duplicated; use distinct texts"
                }
                AnnotationKind::Constraint { .. } => {
                    "Constraint annotations on one node are duplicated; use distinct sources"
                }
                AnnotationKind::AiImmutable(_) => {
                    "AiImmutable annotations on one node are duplicated"
                }
            }));
        }
    }
    Ok(())
}

fn sorted_annotations(
    mut annotations: Vec<Annotation>,
    strings: &HashMap<String, u32>,
) -> Vec<Annotation> {
    // Compare by reference: cloning the intent/source text per comparison made
    // the sort O(n log n x text) and was not bounded by any budget.
    sort_annotations(&mut annotations);
    annotations.dedup_by(|a, b| annotations_are_duplicates(a, b));
    let _ = strings;
    annotations
}

fn sorted_provenance(mut prov: Provenance) -> Result<Provenance> {
    prov.entries.sort_by(|a, b| {
        (a.key.as_str(), prov_kind_rank(&a.value)).cmp(&(b.key.as_str(), prov_kind_rank(&b.value)))
    });
    // Redaction can map two keys onto the marker. Provenance is a map, and the
    // validator refuses duplicate keys, so an image with two entries for one key
    // can never be valid: refuse instead of silently dropping one.
    for window in prov.entries.windows(2) {
        if window[0].key == window[1].key {
            return Err(crate::error::Error::Encode(
                "provenance keys collide after redaction; use distinct keys",
            ));
        }
    }
    Ok(prov)
}
fn prov_kind_rank(value: &ProvValue) -> u32 {
    match value {
        ProvValue::Text(_) => 0,
        ProvValue::Int(_) => 1,
        ProvValue::Flag(_) => 2,
        ProvValue::Hash(_) => 3,
    }
}

#[cfg(test)]
mod redaction_cost_tests {
    use super::{redaction_cost, MAX_REDACTION_SCAN_BYTES};

    /// An empty string is not free to scan: every redaction still walks the
    /// secret table once per pass. Charging zero let 10k empty annotations
    /// against 10k secrets spend eight seconds of release CPU in one encode.
    #[test]
    fn an_empty_text_is_charged_one_pass_per_secret() {
        let secrets: Vec<String> = (0..1_000).map(|index| format!("s{index}")).collect();
        let cost = redaction_cost("", &secrets);
        assert_eq!(cost, secrets.len() * 8);
        assert!(cost <= MAX_REDACTION_SCAN_BYTES);
    }
}

#[cfg(test)]
mod framed_secret_digest_memo_tests {
    use super::{
        annotation_graph_sweeps, annotation_signature, annotation_signature_part_bytes_built,
        annotation_signature_scans, canonical_order, content_key, content_key_framed,
        incoming_annotation_reference_digest, incoming_digest_built_bytes,
        incoming_digest_hashed_bytes, max_annotation_signature_parts_bytes,
        note_annotation_signature_parts_bytes, prepare, remap_annotation_cloned_bytes,
        remap_annotation_moved, render_key_exact, reset_annotation_graph_sweeps,
        reset_annotation_signature_part_bytes_built, reset_incoming_digest_built_bytes,
        reset_incoming_digest_hashed_bytes, reset_max_annotation_signature_parts_bytes,
        reset_remap_annotation_cloned_bytes, reset_remap_annotation_moved,
        reset_subtree_digest_root_frame_hashed_bytes, secret_digest_hash_calls, sorted_annotations,
        subtree_annotation_digest, subtree_digest, subtree_digest_root_frame_hashed_bytes, Error,
        KeyWork, PendingConstraint, Prepared, MAX_ANNOTATION_KEY_BYTES,
        MAX_ANNOTATION_SIGNATURE_DEPTH, MAX_KEY_WORK_BYTES, MAX_PASS_DIGEST_MEMO_ENTRIES,
    };
    use crate::ir::{
        Annotation, AnnotationKind, BinOp, InfinityModule, Inode, NodeId, SecretBytes,
    };
    use crate::unit::UnitTag;

    /// A depth-20 doubling DAG over one 64 KiB secret, wrapped in a
    /// single-element Array: node 0 is the secret, nodes 1..=20 are
    /// `Binary { Add, lhs: prev, rhs: prev }`, node 21 is the Array
    /// subject. The framed render expands the shared subtree ~2^20
    /// times, so it runs past the 1 MiB budget and aborts -- but the
    /// work it does before aborting is the point (R2-INF-CANON-01
    /// review finding #1: the framed render hashes the full secret
    /// once per occurrence, with no memoisation).
    fn doubling_dag_nodes() -> (Vec<Inode>, NodeId) {
        let mut nodes = vec![Inode::Secret(SecretBytes::from("s".repeat(64 << 10)))];
        let mut prev = NodeId(0);
        for _ in 0..20 {
            nodes.push(Inode::Binary {
                op: BinOp::Add,
                lhs: prev,
                rhs: prev,
            });
            prev = NodeId(nodes.len() as u32 - 1);
        }
        nodes.push(Inode::Array {
            elements: vec![prev],
        });
        let subject = NodeId(nodes.len() as u32 - 1);
        (nodes, subject)
    }

    /// The framed render must hash each shared secret once per render,
    /// not once per occurrence: without memoisation the same 64 KiB
    /// secret is hashed ~13.8k times before the 1 MiB budget trips
    /// (pre-fix this test observes that count and fails).
    #[test]
    fn framed_render_hashes_each_shared_secret_once() {
        let (nodes, subject) = doubling_dag_nodes();
        let before = secret_digest_hash_calls();
        let mut work = KeyWork::new();
        let key = render_key_exact(&nodes, subject, true, 1 << 20, &mut work)
            .expect("the render must not error on a valid DAG");
        let calls = secret_digest_hash_calls() - before;
        assert!(
            key.is_none(),
            "setup: the doubling-DAG render must run past the 1 MiB budget"
        );
        assert_eq!(
            calls, 1,
            "R2-INF-CANON-01 #1: the framed render hashed the shared secret              {calls} times in one render; it must hash each secret node once"
        );
    }

    /// Two distinct Array subjects sharing ONE secret node, annotated
    /// identically: their unframed primary keys are the same byte string
    /// (both fold the secret to `SECRET`), so they form one tie group
    /// and `break_key_ties` renders each one framed. Pre-fix each framed
    /// render builds its own secret-digest memo, so the shared secret is
    /// hashed twice across the pass; post-fix the memo is shared across
    /// the pass and it is hashed once (R2-INF-CANON-01 re-review #1).
    #[test]
    fn two_tied_subjects_sharing_one_secret_hash_it_once_per_pass() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let secret = module.push(Inode::Secret(SecretBytes::from("shared-secret-value")));
        let subject_a = module.push(Inode::Array {
            elements: vec![secret],
        });
        let subject_b = module.push(Inode::Array {
            elements: vec![secret],
        });
        module.annotate(subject_a, AnnotationKind::Intent("same-rule".to_string()));
        module.annotate(subject_b, AnnotationKind::Intent("same-rule".to_string()));
        let before = secret_digest_hash_calls();
        let order = canonical_order(module.nodes(), &module, module.annotations())
            .expect("the order must derive for a valid module");
        let calls = secret_digest_hash_calls() - before;
        assert!(
            order.contains(&subject_a) && order.contains(&subject_b),
            "setup: both tied subjects must be ordered"
        );
        assert_eq!(
            calls, 1,
            "R2-INF-CANON-01 re-review #1: the shared secret was hashed {calls} times across the ordering pass; it must be hashed once per pass"
        );
    }

    /// 40 distinct Array subjects sharing ONE 2 MiB string node, all
    /// annotated identically. Every subject's exact render runs past the
    /// 1 MiB key budget, so each render attempt is charged up to the
    /// 1 MiB budget before aborting -- about 2 MiB per subject after the
    /// first (the first subject also pays the two digest walks once,
    /// ~4 MiB; later subjects reuse the bounded pass memo, rework 4
    /// finding #3), so 40 subjects cost ~84 MiB, past the 80 MiB
    /// per-pass work budget. Pre-fix (re-review #1) there was no work
    /// counter, so the order derived (the exploit shape: N subjects
    /// x shared bytes); post-fix the pass fails closed with
    /// `infinity/limit` ("annotation key work") instead of hashing N
    /// times (R2-INF-CANON-01 re-review #1). The ~2 MiB per subject is
    /// measured via the pinned boundary test (37 encode, 38 refused):
    /// 37 subjects cost ~78 MiB < 80 MiB <= 38 subjects at ~80 MiB.
    #[test]
    fn many_tied_subjects_sharing_one_large_string_are_refused_by_the_work_budget() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let big = module.push(Inode::Str("x".repeat(2 << 20)));
        for _ in 0..40 {
            let subject = module.push(Inode::Array {
                elements: vec![big],
            });
            module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
        }
        match canonical_order(module.nodes(), &module, module.annotations()) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "R2-INF-CANON-01 re-review #1: the many-subject module must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    80 << 20,
                    "R2-INF-CANON-01 re-review #1: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "R2-INF-CANON-01 re-review #1: the many-tied-subject module must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
    }

    /// Two subjects differing only in secret placement order by digest:
    /// S1 = Table{a: Secret(X), b: Secret(Y)}, S2 = Table{a: Secret(Y),
    /// b: Secret(X)}. Their framed keys must order by the Blake3 digest
    /// at the first differing position (`a`): whichever secret has the
    /// smaller hex digest sorts its subject first. If the framed render
    /// ever went back to folding secrets to a constant, the two keys
    /// would be equal and this test would fail (R2-INF-CANON-01
    /// re-review #3: the key is a comparison oracle on the digest, so
    /// the order it imposes must be pinned, not just the build-order
    /// invariance the integration tests assert).
    #[test]
    fn tied_subjects_differing_only_in_secret_placement_order_by_digest() {
        fn table_nodes(first: SecretBytes, second: SecretBytes) -> (Vec<Inode>, NodeId) {
            let mut nodes = vec![Inode::Secret(first), Inode::Secret(second)];
            nodes.push(Inode::Table {
                fields: vec![("a".to_string(), NodeId(0)), ("b".to_string(), NodeId(1))],
            });
            (nodes, NodeId(2))
        }
        let x = SecretBytes::from("secret-X-value-001");
        let y = SecretBytes::from("secret-Y-value-001");
        let (nodes_xy, table_xy) = table_nodes(x.clone(), y.clone());
        let (nodes_yx, table_yx) = table_nodes(y.clone(), x.clone());
        // One pass state per arena: the memo is keyed by `NodeId`, which
        // is arena-relative, so a `KeyWork` must never span two node
        // slices (`canonical_order` creates one per pass over one
        // arena). Sharing one here served the first arena's digest for
        // the second arena's NodeId(0) and made the two keys identical.
        let key_xy = content_key_framed(&nodes_xy, table_xy, &mut KeyWork::new())
            .expect("the framed key must render");
        let key_yx = content_key_framed(&nodes_yx, table_yx, &mut KeyWork::new())
            .expect("the framed key must render");
        assert_ne!(
            key_xy, key_yx,
            "R2-INF-CANON-01 re-review #3: two subjects differing only in secret placement must have different framed keys"
        );
        let hex_x = crate::ir::hash_hex(blake3::hash(x.expose()).as_bytes());
        let hex_y = crate::ir::hash_hex(blake3::hash(y.expose()).as_bytes());
        assert_ne!(
            hex_x, hex_y,
            "setup: the two secrets must have different digests"
        );
        assert_eq!(
            key_xy < key_yx,
            hex_x < hex_y,
            "R2-INF-CANON-01 re-review #3: the framed keys must order by the digest at the first differing position (a)"
        );
    }

    /// A mixed exact/hashed framed group: two subjects with identical
    /// unframed primary keys whose framed keys take different paths.
    /// Named units share one discriminant, so the unframed renders are
    /// identical; the framed render carries the unit NAME, so the
    /// subject with a 1.5 MiB name runs past the 1 MiB budget and takes
    /// the hashed framed path while the short-named subject renders
    /// exactly. (R2-INF-CANON-01 re-review #6(d); the integration test
    /// p6d pins the build-order invariance of the same pair.)
    #[test]
    fn mixed_exact_hashed_framed_keys_share_one_primary_key() {
        fn subject_nodes(name: String) -> (Vec<Inode>, NodeId) {
            let mut nodes = vec![Inode::Int(0)];
            nodes.push(Inode::Quantity {
                value: NodeId(0),
                unit: UnitTag::Named(name),
            });
            nodes.push(Inode::Secret(SecretBytes::from("secret-X-value-001")));
            nodes.push(Inode::Table {
                fields: vec![("q".to_string(), NodeId(1)), ("p".to_string(), NodeId(2))],
            });
            (nodes, NodeId(3))
        }
        let (nodes_big, table_big) = subject_nodes("n".repeat(1_500_000));
        let (nodes_small, table_small) = subject_nodes("m".to_string());
        let primary_big =
            content_key(&nodes_big, table_big, &mut KeyWork::new()).expect("primary key");
        let primary_small =
            content_key(&nodes_small, table_small, &mut KeyWork::new()).expect("primary key");
        assert_eq!(
            primary_big, primary_small,
            "setup: the two subjects must share one unframed primary key"
        );
        let framed_big =
            content_key_framed(&nodes_big, table_big, &mut KeyWork::new()).expect("framed key");
        let framed_small =
            content_key_framed(&nodes_small, table_small, &mut KeyWork::new()).expect("framed key");
        assert!(
            framed_big.starts_with('\0'),
            "R2-INF-CANON-01 re-review #6(d): the 1.5 MiB-named subject's framed key must take the hashed path"
        );
        assert!(
            !framed_small.starts_with('\0'),
            "R2-INF-CANON-01 re-review #6(d): the short-named subject's framed key must render exactly"
        );
        assert_ne!(
            framed_big, framed_small,
            "setup: the framed keys must differ"
        );
    }
    /// Rework 3 finding #2 (HIGH): `annotation_signature` filters the
    /// ENTIRE annotation list once per distinct tied subject, and the
    /// scan is free -- `KeyWork` never trips. N subjects x one
    /// annotation each costs N^2 examinations (the reviewer measured
    /// 4k = 128 ms, 8k = 463 ms, 16k = 1.69 s, 32k = 6.79 s -- exact
    /// N^2). Pre-fix this test observes 16,000,000 examinations for
    /// N = 4,000 and fails; post-fix the per-pass index examines only
    /// each subject's own annotations (4,000), so the bound is 2 x N.
    #[test]
    fn annotation_signature_scales_linearly_with_an_annotation_index() {
        const N: usize = 4_000;
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut subjects = Vec::with_capacity(N);
        for _ in 0..N {
            let subject = module.push(Inode::Int(0));
            module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
            subjects.push(subject);
        }
        let before = annotation_signature_scans();
        let order = canonical_order(module.nodes(), &module, module.annotations())
            .expect("the order must derive for a valid module");
        let scans = annotation_signature_scans() - before;
        assert!(
            subjects.iter().all(|subject| order.contains(subject)),
            "setup: every tied subject must be ordered"
        );
        assert!(
            scans <= 2 * N,
            "R2-INF-CANON-01 rework 3 #2: annotation_signature examined {scans} annotations for {N} subjects x one annotation each; it must be O(N), at most {}",
            2 * N
        );
    }

    /// Rework 4 finding #3 (MEDIUM): the work-budget boundary, pinned
    /// at its MEASURED post-fix value -- 37 tied subjects sharing one
    /// 2 MiB string encode, 38 are refused with `infinity/limit`
    /// ("annotation key work", 80 MiB). The rework 3 boundary was 10/11
    /// at 64 MiB: this round restores the bounded cross-walk memo
    /// (rework 3 #7a's root-only rule re-hashed the shared string once
    /// per subject per mode, ~6 MiB/subject) so a later subject pays
    /// only its two capped aborted renders (~2 MiB), and raises the
    /// budget to 80 MiB so a single 64 MiB string with one annotation
    /// (~65 MiB of real work) and two tied subjects sharing one 16 MiB
    /// string (~71 MiB pre-fix) encode. The #7a x #4 conflict of record
    /// section 18.8 is resolved by this combination -- see section 19
    /// for the window analysis ([~71 MiB, ~88 MiB)) and why deriving
    /// from `Limits::default().max_working_bytes` (512 MiB) was
    /// rejected. What this test pins is the boundary AS MEASURED and
    /// the refusal code the spec documents; it must not be weakened
    /// silently.
    #[test]
    fn annotation_work_budget_boundary_is_pinned() {
        fn order_for(n: usize) -> Result<Vec<NodeId>, Error> {
            let mut module = InfinityModule::new();
            let root = module.push(Inode::Int(0));
            module.set_root(Some(root));
            let big = module.push(Inode::Str("x".repeat(2 << 20)));
            for _ in 0..n {
                let subject = module.push(Inode::Array {
                    elements: vec![big],
                });
                module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
            }
            canonical_order(module.nodes(), &module, module.annotations())
        }
        order_for(37).expect(
            "R2-INF-CANON-01 rework 4 #3: 37 tied subjects sharing one 2 MiB string must encode (measured boundary)",
        );
        match order_for(38) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "R2-INF-CANON-01 rework 4 #3: the 38-subject module must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    80 << 20,
                    "R2-INF-CANON-01 rework 4 #3: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "R2-INF-CANON-01 rework 4 #3: 38 tied subjects sharing one 2 MiB string must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
    }

    /// Rework 12 finding F4 (MEDIUM), scaled by CAND-CANON01-RW12-F1
    /// (CRITICAL): the work budget is charged BEFORE the work, not
    /// after. One referrer with a ~900 KiB exact framed key carries
    /// 10,000 distinct-source constraints to one tied subject, so the
    /// single incoming digest is ~9 GiB -- past the 80 MiB pass budget
    /// by two orders of magnitude. At 100 constraints the old shape
    /// proved only the hashing charge; at 10,000 it proves the BUILD
    /// charge too: without the build-loop charge the vector
    /// materialises ~9 GiB before the first pair charge and Rust
    /// aborts on allocation failure. Post-fix each pair is charged
    /// before it is pushed, so the built-bytes counter stays within
    /// the budget plus one pair, nothing is ever hashed, and every
    /// public entry point -- `canonical_order`, `encode`, `validate`,
    /// `validate_canonical` -- refuses with infinity/limit
    /// (annotation key work) instead of allocating. The `validate` /
    /// `validate_canonical` phases run on bytes emitted WITHOUT
    /// canonicalisation: the attack module cannot be encoded (its
    /// `prepare` fails), so the image is hand-built from a `Prepared`
    /// in arena order -- the shape a foreign or legacy encoder would
    /// emit -- with the canonical flag and content hash set, so the
    /// only failure on the read path is the Limit from the re-encode
    /// inside validation.
    #[test]
    fn incoming_digest_charges_work_before_hashing() {
        // Both counters are per-phase: each phase runs the ordering
        // pass once, on a fresh budget, so each phase's built and
        // hashed bytes must stay within the budget plus one pair.
        fn assert_built_and_hashed_within_budget(one_pair: usize) {
            let built = incoming_digest_built_bytes();
            assert!(
                built <= MAX_KEY_WORK_BYTES + one_pair,
                "CAND-CANON01-RW12-F1: the digest built {built} bytes before the budget refused it; it must build at most the budget plus one pair ({})",
                MAX_KEY_WORK_BYTES + one_pair
            );
            let hashed = incoming_digest_hashed_bytes();
            assert!(
                hashed <= MAX_KEY_WORK_BYTES + one_pair,
                "R2-INF-CANON-01 rework 12 F4: the digest hashed {hashed} bytes before the budget refused it; it must hash at most the budget plus one pair ({})",
                MAX_KEY_WORK_BYTES + one_pair
            );
        }
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        // The referrer: a ~900 KiB string, so its framed key is an
        // exact render just under the 1 MiB budget.
        let big = module.push(Inode::Str("x".repeat(900_000)));
        // The tied subject and its twin: Int(7) + Intent("E").
        let first = module.push(Inode::Int(7));
        module.annotate(first, AnnotationKind::Intent("E".to_string()));
        let second = module.push(Inode::Int(7));
        module.annotate(second, AnnotationKind::Intent("E".to_string()));
        // 10,000 distinct-source constraints from the one referrer to
        // the first subject: one digest of ~10,000 x (5 + ~900k + 16)
        // bytes, ~9 GiB. The sources are five bytes (`s0000`..`s9999`).
        for i in 0..10_000 {
            module.annotate(
                big,
                AnnotationKind::Constraint {
                    source: format!("s{i:04}"),
                    expr: first,
                },
            );
        }
        // One pair's bytes, from the referrer's actual framed key.
        let mut probe = KeyWork::new();
        let key_len = content_key_framed(module.nodes(), big, &mut probe)
            .expect("the referrer must key")
            .len();
        let one_pair = 5 + key_len + 16;
        assert!(
            key_len > 800_000,
            "setup: the referrer's framed key must be a ~900 KiB exact render, got {key_len}"
        );
        assert!(
            10_000u64 * one_pair as u64 > MAX_KEY_WORK_BYTES as u64,
            "setup: the single digest ({} bytes) must exceed the 80 MiB budget",
            10_000u64 * one_pair as u64
        );
        // Phase 1 -- `canonical_order`: the ordering pass itself.
        reset_incoming_digest_built_bytes();
        reset_incoming_digest_hashed_bytes();
        match canonical_order(module.nodes(), &module, module.annotations()) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "R2-INF-CANON-01 rework 12 F4: the over-budget digest must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    MAX_KEY_WORK_BYTES as u64,
                    "R2-INF-CANON-01 rework 12 F4: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "R2-INF-CANON-01 rework 12 F4: the over-budget digest must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
        assert_built_and_hashed_within_budget(one_pair);
        // Phase 2 -- `encode`: the public in-memory entry point.
        reset_incoming_digest_built_bytes();
        reset_incoming_digest_hashed_bytes();
        match crate::encode::encode(&module) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "CAND-CANON01-RW12-F1: encode of the over-budget module must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    MAX_KEY_WORK_BYTES as u64,
                    "CAND-CANON01-RW12-F1: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "CAND-CANON01-RW12-F1: encode of the over-budget module must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
        assert_built_and_hashed_within_budget(one_pair);
        // Phase 3 -- the wire: bytes for the attack module, emitted
        // WITHOUT canonicalisation. The module cannot be encoded --
        // its `prepare` fails on the digest -- so the image is
        // hand-built from a `Prepared` in arena order (identity
        // remap), exactly the shape a foreign or legacy encoder would
        // emit for the same content: nodes and annotations as stored,
        // the string heap collected the way `prepare` collects it
        // (node strings plus annotation prose, sorted and deduped),
        // annotations sorted the way `prepare` sorts them, and the
        // canonical flag plus content hash set, so the image is
        // structurally valid and the only failure on the read path is
        // the Limit from the re-encode inside validation.
        let nodes: Vec<Inode> = module.nodes().to_vec();
        let mut strings = Vec::new();
        for node in &nodes {
            node.strings(&mut strings);
        }
        for annotation in module.annotations() {
            match &annotation.kind {
                AnnotationKind::Intent(text) => strings.push(text.clone()),
                AnnotationKind::Constraint { source, .. } => strings.push(source.clone()),
                AnnotationKind::AiImmutable(_) => {}
            }
        }
        strings.sort();
        strings.dedup();
        let string_index: std::collections::HashMap<String, u32> = strings
            .iter()
            .enumerate()
            .map(|(index, value)| (value.clone(), index as u32))
            .collect();
        let annotations = sorted_annotations(module.annotations().to_vec(), &string_index);
        let prepared = Prepared {
            nodes,
            root: module.root(),
            bindings: Vec::new(),
            annotations,
            provenance: None,
            strings,
            units: Vec::new(),
            types: Vec::new(),
            blobs: Vec::new(),
            hashes: Vec::new(),
            numbers: Vec::new(),
            extensions: Vec::new(),
            string_index,
            unit_index: std::collections::HashMap::new(),
            type_index: std::collections::HashMap::new(),
            blob_index: std::collections::HashMap::new(),
            hash_index: std::collections::HashMap::new(),
            number_index: std::collections::HashMap::new(),
        };
        let mut image = Vec::new();
        crate::encode::encode_prepared_into(
            &prepared,
            crate::layout::EncodeOpts::default(),
            crate::layout::Limits::default(),
            &mut image,
        )
        .expect("the hand-built image must emit");
        // The image is small: the ~900 KiB string is stored once and
        // each of the 10,000 constraints is one 16-byte record. The
        // review's ~1-3 MiB shape is what makes the finding an
        // amplification: a ~1 MiB image drives ~9 GiB of work.
        assert!(
            (1 << 20) < image.len() && image.len() < (3 << 20),
            "CAND-CANON01-RW12-F1: the attack image must be ~1-3 MiB (one stored copy of the referrer plus 10,000 small records); got {} bytes",
            image.len()
        );
        // The bytes decode, leniently: they are structurally valid and
        // carry the attack module.
        let decoded = crate::decode::decode_with(
            &image,
            crate::layout::DecodeOpts {
                verify_canonical: false,
                ..Default::default()
            },
        )
        .expect("the hand-built image must decode with verify_canonical:false");
        assert_eq!(
            decoded.annotations().len(),
            10_002,
            "CAND-CANON01-RW12-F1: the decoded image must carry the 10,000 constraints plus the two Intents"
        );
        // Phase 4 -- `validate` and `validate_canonical`: the default
        // untrusted-input path. Both re-encode inside validation, and
        // the re-encode must refuse with the Limit -- not Ok, not a
        // panic, not an abort, and not `infinity/not-canonical` (a
        // ceiling is not a canonicality answer: the map in
        // `validate.rs` passes `Error::Limit` through unchanged).
        reset_incoming_digest_built_bytes();
        reset_incoming_digest_hashed_bytes();
        match crate::validate::validate(&image) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "CAND-CANON01-RW12-F1: validate of the attack image must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    MAX_KEY_WORK_BYTES as u64,
                    "CAND-CANON01-RW12-F1: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "CAND-CANON01-RW12-F1: validate of the attack image must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
        assert_built_and_hashed_within_budget(one_pair);
        reset_incoming_digest_built_bytes();
        reset_incoming_digest_hashed_bytes();
        match crate::validate::validate_canonical(&image, crate::layout::Limits::default()) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "CAND-CANON01-RW12-F1: validate_canonical of the attack image must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    MAX_KEY_WORK_BYTES as u64,
                    "CAND-CANON01-RW12-F1: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "CAND-CANON01-RW12-F1: validate_canonical of the attack image must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
        assert_built_and_hashed_within_budget(one_pair);
    }

    /// CAND-CANON01-RW12-F1 (CRITICAL), digest level: the build loop of
    /// `incoming_annotation_reference_digest` must charge the pass work
    /// budget BEFORE materialising each pair. The F4 charge used to sit
    /// only in the hashing loop, after `refs.sort()`, so the full vector
    /// CAND-CANON01-RW12-F1-R1 (HIGH): the incoming digest framing is
    /// platform-width independent. The digest length-prefixed each
    /// pair's source and key with `usize::to_le_bytes()` -- 4 bytes on
    /// i686/wasm32, 8 on x86_64 -- so two tied subjects could sort
    /// differently across targets, changing the node remap and giving
    /// one logical module two canonical addresses (and two content
    /// hashes), against layout.md section 1.3 ("stable across ...
    /// machines"). The lengths are now framed as u64, matching the
    /// signature-parts framing. This test pins the digest BYTES of a
    /// fixed input: the asymmetric-referrer shape from
    /// `incoming_annotation_reference_digest_distinguishes_asymmetric_referrers`
    /// (two Int(7)+Intent("E") tied subjects; Array `a` constrains
    /// `first` with source "p"; Array `b` constrains `second` with
    /// "q" and `first` with "r"). The golden hex below was measured on
    /// a 64-bit build, where the u64 framing is byte-identical to the
    /// old `usize` framing -- so the value is the normative digest,
    /// and a 32-bit build with the old framing fails this test (its
    /// digest is `b4d545bfe8216edcbe5328bdf61fe578e91ee2fb1dd1f64f6d3b963f14f1ec0a`,
    /// measured by the round-2 probe before the fix). A same-target
    /// comparison alone cannot catch this (it passes on either width);
    /// only the fixed hex does.
    #[test]
    fn incoming_digest_framing_is_width_independent_golden() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let first = module.push(Inode::Int(7));
        module.annotate(first, AnnotationKind::Intent("E".to_string()));
        let second = module.push(Inode::Int(7));
        module.annotate(second, AnnotationKind::Intent("E".to_string()));
        let a = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(
            a,
            AnnotationKind::Constraint {
                source: "p".to_string(),
                expr: first,
            },
        );
        let b = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(
            b,
            AnnotationKind::Constraint {
                source: "q".to_string(),
                expr: second,
            },
        );
        module.annotate(
            b,
            AnnotationKind::Constraint {
                source: "r".to_string(),
                expr: first,
            },
        );
        fn digest_for(module: &InfinityModule, source: &str) -> [u8; 32] {
            let mut annotation_index: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotation in module.annotations() {
                annotation_index
                    .entry(annotation.node)
                    .or_default()
                    .push(annotation);
            }
            let mut incoming: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotations in annotation_index.values() {
                for annotation in annotations {
                    if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                        incoming.entry(*expr).or_default().push(annotation);
                    }
                }
            }
            let mut work = KeyWork::new();
            let target = module
                .annotations()
                .iter()
                .find_map(|annotation| match &annotation.kind {
                    AnnotationKind::Constraint { source: s, expr } if s == source => Some(*expr),
                    _ => None,
                })
                .expect("the source must point at a node");
            incoming_annotation_reference_digest(&incoming, module.nodes(), target, &mut work)
                .expect("the digest must compute")
        }
        let digest_p = digest_for(&module, "p");
        let digest_q = digest_for(&module, "q");
        assert_eq!(
            crate::ir::hash_hex(&digest_p),
            "c791faaf99f1344750c4bac26dc8c048b98fd9264e7fa342d84d09bfc84fcfed",
            "CAND-CANON01-RW12-F1-R1: the incoming digest of the fixed asymmetric-referrer shape must be the normative u64-framed digest"
        );
        assert_ne!(
            digest_p, digest_q,
            "CAND-CANON01-RW12-F1-R1 setup: the two asymmetrically-referenced subjects must have different incoming digests"
        );
    }

    /// -- one framed-key clone per pair -- was built before any charge
    /// fired. Shape: the same ~900 KiB referrer as
    /// `incoming_digest_charges_work_before_hashing`, with 100
    /// distinct-source constraints to one tied subject: 100 pairs is
    /// ~90 MiB, past the 80 MiB budget, but small enough to run safely
    /// against the unfixed code -- the pre-fix run of this test IS the
    /// reproduction, and it must FAIL at the built-bytes assertion
    /// below. The digest is called directly, with a fresh pass budget,
    /// so no sibling fix can mask the charge placement (CANON-01
    /// §34.7: an encode-level test can be masked by a sibling fix, so
    /// the control targets the exact level the fix changes). Post-fix
    /// the build refuses at the pair that would exceed the budget, so
    /// the built bytes stay within the budget plus one pair and
    /// nothing is ever hashed; pre-fix all 100 pairs are built
    /// (~90 MiB) and the refusal comes only from the hashing loop,
    /// after the ~90 MiB is already held.
    #[test]
    fn incoming_digest_build_loop_charges_before_materialising() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        // The referrer: a ~900 KiB string, so its framed key is an
        // exact render just under the 1 MiB budget.
        let big = module.push(Inode::Str("x".repeat(900_000)));
        // The tied subject and its twin: Int(7) + Intent("E").
        let first = module.push(Inode::Int(7));
        module.annotate(first, AnnotationKind::Intent("E".to_string()));
        let second = module.push(Inode::Int(7));
        module.annotate(second, AnnotationKind::Intent("E".to_string()));
        // 100 distinct-source constraints from the one referrer to the
        // first subject: one digest of ~100 x (4 + ~900k + 16) bytes.
        for i in 0..100 {
            module.annotate(
                big,
                AnnotationKind::Constraint {
                    source: format!("s{i:03}"),
                    expr: first,
                },
            );
        }
        // One pair's bytes, from the referrer's actual framed key.
        let mut probe = KeyWork::new();
        let key_len = content_key_framed(module.nodes(), big, &mut probe)
            .expect("the referrer must key")
            .len();
        let one_pair = 4 + key_len + 16;
        assert!(
            key_len > 800_000,
            "setup: the referrer's framed key must be a ~900 KiB exact render, got {key_len}"
        );
        assert!(
            100 * one_pair > MAX_KEY_WORK_BYTES,
            "setup: the single digest ({} bytes) must exceed the 80 MiB budget",
            100 * one_pair
        );
        // The incoming index, the way `canonical_order` builds it: the
        // annotations whose constraint expression is the subject.
        let mut incoming: std::collections::HashMap<NodeId, Vec<&Annotation>> =
            std::collections::HashMap::new();
        for annotation in module.annotations() {
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                incoming.entry(*expr).or_default().push(annotation);
            }
        }
        reset_incoming_digest_built_bytes();
        reset_incoming_digest_hashed_bytes();
        let mut work = KeyWork::new();
        match incoming_annotation_reference_digest(
            &incoming,
            module.nodes(),
            first,
            &mut work,
        ) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "CAND-CANON01-RW12-F1: the over-budget digest must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    MAX_KEY_WORK_BYTES as u64,
                    "CAND-CANON01-RW12-F1: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "CAND-CANON01-RW12-F1: the over-budget digest must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
        let built = incoming_digest_built_bytes();
        assert!(
            built <= MAX_KEY_WORK_BYTES + one_pair,
            "CAND-CANON01-RW12-F1: the digest built {built} bytes before the budget refused it; it must build at most the budget plus one pair ({})",
            MAX_KEY_WORK_BYTES + one_pair
        );
        let hashed = incoming_digest_hashed_bytes();
        assert!(
            hashed <= MAX_KEY_WORK_BYTES + one_pair,
            "CAND-CANON01-RW12-F1: the digest hashed {hashed} bytes before the budget refused it; it must hash at most the budget plus one pair ({})",
            MAX_KEY_WORK_BYTES + one_pair
        );
    }

    /// Rework 3 finding #2 (HIGH): the same linearity bound at N=32k,
    /// the reviewer's second measurement point (32k = 6.79 s pre-fix,
    /// exact N^2; 4k = 128 ms). Post-fix the per-pass index examines
    /// only each subject's own annotation: 32,000 examinations for
    /// 32,000 subjects, and the order still derives.
    #[test]
    fn annotation_signature_scales_linearly_at_32k_subjects() {
        const N: usize = 32_000;
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut subjects = Vec::with_capacity(N);
        for _ in 0..N {
            let subject = module.push(Inode::Int(0));
            module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
            subjects.push(subject);
        }
        let before = annotation_signature_scans();
        let order = canonical_order(module.nodes(), &module, module.annotations())
            .expect("the order must derive for a valid module");
        let scans = annotation_signature_scans() - before;
        assert!(
            subjects.iter().all(|subject| order.contains(subject)),
            "setup: every tied subject must be ordered"
        );
        assert!(
            scans <= 2 * N,
            "R2-INF-CANON-01 rework 3 #2: annotation_signature examined {scans} annotations for {N} subjects x one annotation each; it must be O(N), at most {}",
            2 * N
        );
    }

    /// Rework 3 finding #5 (LOW): `digest_own` hashes the framed secret
    /// directly, bypassing `work.secret_digests` and the test counter,
    /// so a secret inside both an over-1 MiB subject (digest path) and
    /// an exact key is hashed twice per pass. Shape: A/A' are large
    /// tied subjects sharing one 2 MiB string but holding different
    /// secrets S/S' (framed digest path); B/B' are small tied subjects
    /// holding the SAME secrets S/S' (exact framed render). Two
    /// distinct secrets, so the pass must hash exactly 2 times:
    /// pre-fix it hashes 4 (digest path once per large subject +
    /// render once per small subject) and fails.
    #[test]
    fn digest_path_and_exact_render_share_one_secret_hash_per_pass() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let big = module.push(Inode::Str("x".repeat(2 << 20)));
        let secret_s = module.push(Inode::Secret(SecretBytes::from("secret-S-value-001")));
        let secret_t = module.push(Inode::Secret(SecretBytes::from("secret-T-value-001")));
        let build_large = |module: &mut InfinityModule, secret: NodeId| {
            module.push(Inode::Table {
                fields: vec![("s".to_string(), big), ("p".to_string(), secret)],
            })
        };
        let build_small = |module: &mut InfinityModule, secret: NodeId| {
            module.push(Inode::Table {
                fields: vec![("p".to_string(), secret)],
            })
        };
        let a = build_large(&mut module, secret_s);
        let a_prime = build_large(&mut module, secret_t);
        let b = build_small(&mut module, secret_s);
        let b_prime = build_small(&mut module, secret_t);
        for subject in [a, a_prime, b, b_prime] {
            module.annotate(subject, AnnotationKind::Intent("same-rule".to_string()));
        }
        let before = secret_digest_hash_calls();
        let order = canonical_order(module.nodes(), &module, module.annotations())
            .expect("the order must derive for a valid module");
        let calls = secret_digest_hash_calls() - before;
        assert!(
            [a, a_prime, b, b_prime]
                .iter()
                .all(|subject| order.contains(subject)),
            "setup: all four tied subjects must be ordered"
        );
        assert_eq!(
            calls, 2,
            "R2-INF-CANON-01 rework 3 #5: the pass hashed a secret {calls} times for 2 distinct secrets; each secret must be hashed once per pass"
        );
    }

    /// Rework 4 finding #3 (MEDIUM): rework 3 finding #7a's root-only
    /// rule is SUPERSEDED -- the bounded cross-walk memo shares every
    /// node of a small walk, not just its root. A walk over an 11-node
    /// subtree must leave exactly 11 pass-memo entries (its root and
    /// all 10 children): under the root-only rule it leaves 1. The cap
    /// test below pins the bound for large walks.
    #[test]
    fn subtree_digest_pass_memo_shares_a_small_walk() {
        let mut nodes: Vec<Inode> = Vec::new();
        let mut fields = Vec::new();
        for index in 0..10 {
            let child = nodes.len() as u32;
            nodes.push(Inode::Int(index));
            fields.push((format!("f{index}"), NodeId(child)));
        }
        let root = NodeId(nodes.len() as u32);
        nodes.push(Inode::Table { fields });
        let mut work = KeyWork::new();
        let _digest = subtree_digest(&nodes, root, true, &mut work)
            .expect("the digest must compute for a valid subtree");
        assert_eq!(
            work.subtree_digests.len(),
            11,
            "R2-INF-CANON-01 rework 4 #3: one 11-node walk left {} pass-memo entries; every node of a small walk must be shared",
            work.subtree_digests.len()
        );
    }

    /// Rework 3 finding #7b (LOW): the render stack valve reports a
    /// work limit as `Error::Encode` (no stable code) while every other
    /// ceiling here is `infinity/limit`. A self-cyclic node (defence in
    /// depth -- `prepare()` rejects cycles first, so this calls the
    /// render directly) must fail with `Error::Limit`, kind
    /// "annotation key render stack", limit 65,536 (the valve in
    /// `render_key_exact`): pre-fix it returns `Error::Encode`.
    #[test]
    fn render_stack_valve_reports_a_limit() {
        let nodes = vec![Inode::Array {
            elements: vec![NodeId(0)],
        }];
        match render_key_exact(&nodes, NodeId(0), true, 1 << 20, &mut KeyWork::new()) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key render stack",
                    "R2-INF-CANON-01 rework 3 #7b: the stack valve must report the render-stack kind"
                );
                assert_eq!(
                    limit, 65_536,
                    "R2-INF-CANON-01 rework 3 #7b: the stack valve limit must be the 65,536-entry valve"
                );
            }
            other => panic!(
                "R2-INF-CANON-01 rework 3 #7b: the stack valve must fail with infinity/limit; got {other:?}"
            ),
        }
    }

    /// Rework 4 finding #4 (LOW): constraint-expression renders are
    /// charged to the 64 MiB key cap twice -- once in
    /// `annotation_signature` (`rendered.len()`) and once in
    /// `break_key_ties` (`key.len()`, which already contains the parts).
    /// 34 tied subjects each carrying one Constraint whose expression
    /// renders to ~1 MiB hold ~34 MiB of retained keys, but pre-fix the
    /// double charge bills ~68 MiB and the pass refuses with
    /// `infinity/limit` ("annotation key bytes"). Post-fix only the
    /// retained bytes are billed (the caller bills `key.len()`) and the
    /// module encodes.
    #[test]
    fn constraint_expression_renders_are_billed_once_against_the_key_cap() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let expr = module.push(Inode::Str("x".repeat(1_000_000)));
        let mut subjects = Vec::with_capacity(34);
        for _ in 0..34 {
            let subject = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: String::new(),
                    expr,
                },
            );
            subjects.push(subject);
        }
        let order = canonical_order(module.nodes(), &module, module.annotations())
            .expect("R2-INF-CANON-01 rework 4 #4: 34 tied subjects holding ~34 MiB of retained keys must encode");
        assert!(
            subjects.iter().all(|subject| order.contains(subject)),
            "setup: every tied subject must be ordered"
        );
    }

    /// Rework 4 finding #3 (MEDIUM): the pass memo is capped at
    /// `MAX_PASS_DIGEST_MEMO_BYTES` (1 MiB) of stored digests. A walk
    /// over a 40,000-node subtree must leave exactly 32,768 entries --
    /// the cap -- not one per node (uncapped: 40,000) and not one
    /// (rework 3 #7a's root-only rule, superseded here). The digest
    /// itself is still exact: the cap only affects the pass memo, never
    /// the returned digest (a second walk over the same root returns
    /// the same digest).
    #[test]
    fn subtree_digest_pass_memo_is_capped() {
        let mut nodes: Vec<Inode> = Vec::new();
        let mut fields = Vec::new();
        for index in 0..40_000 {
            let child = nodes.len() as u32;
            nodes.push(Inode::Int(index));
            fields.push((format!("f{index}"), NodeId(child)));
        }
        let root = NodeId(nodes.len() as u32);
        nodes.push(Inode::Table { fields });
        let mut work = KeyWork::new();
        let digest = subtree_digest(&nodes, root, true, &mut work)
            .expect("the digest must compute for a valid subtree");
        assert_eq!(
            work.subtree_digests.len(),
            32_768,
            "R2-INF-CANON-01 rework 4 #3: a 40,000-node walk left {} pass-memo entries; the cap is 32,768",
            work.subtree_digests.len()
        );
        let mut work2 = KeyWork::new();
        let digest2 = subtree_digest(&nodes, root, true, &mut work2)
            .expect("the digest must compute for a valid subtree");
        assert_eq!(
            digest, digest2,
            "R2-INF-CANON-01 rework 4 #3: the capped memo must not change the digest"
        );
    }

    /// Rework 4 finding #3 (MEDIUM) + #5 (LOW): the pass memo is
    /// shared across walks, including for CHILDREN (the rework 3 #7a
    /// root-only rule shared only walk roots). Two walks over Array
    /// subjects sharing one string child: the first walk memoises the
    /// string's digest, so the second walk adds only its own root --
    /// the memo grows by 1 entry, not by the shared subtree.
    #[test]
    fn subtree_digest_pass_memo_reuses_a_shared_child() {
        let nodes = vec![
            Inode::Str("x".repeat(2 << 20)),
            Inode::Array {
                elements: vec![NodeId(0)],
            },
            Inode::Array {
                elements: vec![NodeId(0)],
            },
        ];
        let mut work = KeyWork::new();
        let _digest = subtree_digest(&nodes, NodeId(1), true, &mut work)
            .expect("the first digest must compute");
        assert_eq!(
            work.subtree_digests.len(),
            2,
            "R2-INF-CANON-01 rework 4 #3: the first walk must memoise its root and its shared child (2 entries); got {}",
            work.subtree_digests.len()
        );
        let _digest = subtree_digest(&nodes, NodeId(2), true, &mut work)
            .expect("the second digest must compute");
        assert_eq!(
            work.subtree_digests.len(),
            3,
            "R2-INF-CANON-01 rework 4 #3/#5: the second walk over a subject sharing the string child must add only its own root (3 entries total); got {}",
            work.subtree_digests.len()
        );
    }

    /// Rework 4 finding #1 (HIGH): the tie-break key is closed over
    /// the subtree. Two node slices that differ ONLY in a descendant's
    /// annotation must digest differently: subject = Array[Int(1)],
    /// child annotated Intent("aaa") vs Intent("bbb"), same own
    /// annotation Intent("same") on the subject. A control with
    /// identical annotations digests identically. (The integration test
    /// p8 proves the same thing end to end through `encode`; this pins
    /// the digest itself.)
    #[test]
    fn subtree_annotation_digest_differs_when_only_a_descendant_annotation_differs() {
        fn build_index(
            annotations: &[Annotation],
        ) -> std::collections::HashMap<NodeId, Vec<&Annotation>> {
            let mut index: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotation in annotations {
                index.entry(annotation.node).or_default().push(annotation);
            }
            index
        }
        fn digest_for(child_text: &str) -> [u8; 32] {
            let nodes = vec![
                Inode::Int(0),
                Inode::Int(1),
                Inode::Array {
                    elements: vec![NodeId(1)],
                },
            ];
            let subject = NodeId(2);
            let annotations = vec![
                Annotation {
                    node: subject,
                    kind: AnnotationKind::Intent("same".to_string()),
                },
                Annotation {
                    node: NodeId(1),
                    kind: AnnotationKind::Intent(child_text.to_string()),
                },
            ];
            let index = build_index(&annotations);
            let mut work = KeyWork::new();
            let mut visiting = std::collections::HashSet::new();
            let (parts, billable) =
                annotation_signature(&nodes, &index, subject, &mut work, &mut visiting, 0)
                    .expect("the root parts must build");
            subtree_annotation_digest(
                &nodes,
                subject,
                &index,
                (parts, billable),
                &mut work,
                &mut visiting,
                0,
            )
            .expect("the digest must compute for a valid subtree")
        }
        let digest_aaa = digest_for("aaa");
        let digest_bbb = digest_for("bbb");
        assert_ne!(
            digest_aaa, digest_bbb,
            "R2-INF-CANON-01 rework 4 #1: the subtree-annotation digest must differ when only a descendant annotation differs"
        );
        assert_eq!(
            digest_aaa,
            digest_for("aaa"),
            "R2-INF-CANON-01 rework 4 #1: the subtree-annotation digest must be deterministic for identical annotations"
        );
    }

    /// Rework 4 finding #4 (LOW), descendant shape: a module with
    /// over 64 MiB of TRANSIENT constraint-expression renders and under 64 MiB of
    /// retained keys must encode. Two tied subjects SHARE 80 children
    /// (Int(0..80), one node each); every child carries a Constraint
    /// whose (shared) expression renders to ~900 KiB. The children have
    /// distinct contents, so each has a unique primary key and no
    /// tie-break key is ever built for them: their renders are computed
    /// only to hash the child's annotation parts into the subjects'
    /// subtree-annotation digests -- they are never retained -- so
    /// ~72 MiB of transient renders must not trip the 64 MiB
    /// retained-key cap. (Sharing the children between the subjects is
    /// the point: distinct children per subject would tie pairwise and
    /// retain their parts in their own tie-break keys.) The expression
    /// is shared (one node), so its key is retained once (~900 KiB); if
    /// `annotation_signature` billed the renders again (the pre-fix
    /// double charge), this refuses with "annotation key bytes" -- see
    /// negctl4 in the record.
    #[test]
    fn transient_constraint_renders_over_the_key_cap_still_encode() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let expr = module.push(Inode::Str("x".repeat(900_000)));
        let mut children = Vec::with_capacity(80);
        for index in 0..80 {
            let child = module.push(Inode::Int(index));
            module.annotate(
                child,
                AnnotationKind::Constraint {
                    source: String::new(),
                    expr,
                },
            );
            children.push(child);
        }
        let mut subjects = Vec::with_capacity(2);
        for _ in 0..2 {
            let subject = module.push(Inode::Array {
                elements: children.clone(),
            });
            module.annotate(subject, AnnotationKind::Intent("same".to_string()));
            subjects.push(subject);
        }
        let order = canonical_order(module.nodes(), &module, module.annotations())
            .expect("R2-INF-CANON-01 rework 4 #4: ~72 MiB of transient expression renders with <64 MiB of retained keys must encode");
        assert!(
            subjects.iter().all(|subject| order.contains(subject)),
            "setup: every tied subject must be ordered"
        );
    }

    /// Rework 5 finding #1 (CRITICAL): `annotation_signature` built the
    /// parts for ALL of a node's annotations and only then did
    /// `break_key_ties` check the 64 MiB key cap, so one node with 200
    /// Constraint annotations sharing one 900 KiB expression retained
    /// ~180 MiB of parts before anything tripped (reviewer: n=100 ->
    /// 252.4 MiB peak, n=200 -> 503.0 MiB, n=400 -> 1004.3 MiB). Two
    /// tied subjects each carrying 200 constraints (distinct sources,
    /// one shared 900 KiB expression) must be refused with
    /// `infinity/limit` ("annotation key bytes"), and the largest parts
    /// vector any single signature call built must stay within one key
    /// cap plus one part (a single rendered expression can be up to the
    /// 1 MiB render budget).
    #[test]
    fn annotation_signature_parts_are_bounded_by_the_key_cap() {
        // Rework 6 finding #8 (LOW): reset the thread high-water mark
        // first -- an earlier test on this thread may have built large
        // parts, and the assertion below reads this test's calls only.
        reset_max_annotation_signature_parts_bytes();
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let expr = module.push(Inode::Str("x".repeat(900_000)));
        for _ in 0..2 {
            let subject = module.push(Inode::Array {
                elements: vec![root],
            });
            for index in 0..200 {
                module.annotate(
                    subject,
                    AnnotationKind::Constraint {
                        source: format!("s{index}"),
                        expr,
                    },
                );
            }
        }
        match canonical_order(module.nodes(), &module, module.annotations()) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key bytes",
                    "R2-INF-CANON-01 rework 5 #1: the many-constraint module must be refused by the key-bytes cap"
                );
                assert_eq!(
                    limit,
                    64 << 20,
                    "R2-INF-CANON-01 rework 5 #1: the key-bytes cap must be 64 MiB"
                );
            }
            other => panic!(
                "R2-INF-CANON-01 rework 5 #1: the many-constraint module must be refused with infinity/limit (annotation key bytes); got {other:?}"
            ),
        }
        let max_parts = max_annotation_signature_parts_bytes();
        assert!(
            max_parts <= MAX_ANNOTATION_KEY_BYTES + (1 << 20),
            "R2-INF-CANON-01 rework 5 #1: one signature call built {max_parts} bytes of parts; it must stay within one key cap plus one part"
        );
    }

    /// Rework 5 finding #3 (HIGH): successful constraint-expression
    /// renders were never charged to the work budget --
    /// `render_key_exact` leaves them uncharged because "their bytes
    /// are kept keys", but for `annotation_signature` the framed
    /// expression render is transient (hashed into the
    /// subtree-annotation digest and dropped). Two tied subjects
    /// sharing 200 children, each child annotated Constraint{expr: one
    /// shared 900 KiB Str}, must be refused with `infinity/limit`
    /// ("annotation key work"): ~180 MB of render work for a ~1 MB
    /// image (reviewer: k=200 -> Ok, 209 ms, ~180 MB of render work).
    /// The 80 x 900 KB = 72 MB transient test above stays the
    /// near-boundary control (72 MB < 80 MiB).
    #[test]
    fn successful_constraint_renders_are_charged_to_the_work_budget() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let expr = module.push(Inode::Str("x".repeat(900_000)));
        let mut children = Vec::with_capacity(200);
        for index in 0..200 {
            let child = module.push(Inode::Int(index));
            module.annotate(
                child,
                AnnotationKind::Constraint {
                    source: String::new(),
                    expr,
                },
            );
            children.push(child);
        }
        for _ in 0..2 {
            let subject = module.push(Inode::Array {
                elements: children.clone(),
            });
            module.annotate(subject, AnnotationKind::Intent("same".to_string()));
        }
        match canonical_order(module.nodes(), &module, module.annotations()) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation key work",
                    "R2-INF-CANON-01 rework 5 #3: the many-render module must be refused by the work budget"
                );
                assert_eq!(
                    limit,
                    80 << 20,
                    "R2-INF-CANON-01 rework 5 #3: the work budget must be 80 MiB"
                );
            }
            other => panic!(
                "R2-INF-CANON-01 rework 5 #3: the many-render module must be refused with infinity/limit (annotation key work); got {other:?}"
            ),
        }
    }

    /// Rework 5 finding #2 (HIGH): the subtree-annotation digest must
    /// differ when only an EXPRESSION node's own annotation differs.
    /// Subject = Array[Int(1)] annotated Constraint{source:"", expr:
    /// ea}; ea = Int(1) annotated Intent("aaa") vs Intent("bbb"). The
    /// two expressions render identically, so without the digest bound
    /// into the constraint part the two subjects would digest alike
    /// (the r2 p9 test proves the same thing end to end through
    /// `encode`; this pins the digest itself).
    #[test]
    fn subtree_annotation_digest_differs_when_only_an_expression_annotation_differs() {
        fn build_index(
            annotations: &[Annotation],
        ) -> std::collections::HashMap<NodeId, Vec<&Annotation>> {
            let mut index: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotation in annotations {
                index.entry(annotation.node).or_default().push(annotation);
            }
            index
        }
        fn digest_for(expr_text: &str) -> [u8; 32] {
            let nodes = vec![
                Inode::Int(1),
                Inode::Int(1),
                Inode::Array {
                    elements: vec![NodeId(1)],
                },
            ];
            let subject = NodeId(2);
            let expr = NodeId(0);
            let annotations = vec![
                Annotation {
                    node: subject,
                    kind: AnnotationKind::Constraint {
                        source: String::new(),
                        expr,
                    },
                },
                Annotation {
                    node: expr,
                    kind: AnnotationKind::Intent(expr_text.to_string()),
                },
            ];
            let index = build_index(&annotations);
            let mut work = KeyWork::new();
            let mut visiting = std::collections::HashSet::new();
            let (parts, billable) =
                annotation_signature(&nodes, &index, subject, &mut work, &mut visiting, 0)
                    .expect("the root parts must build");
            subtree_annotation_digest(
                &nodes,
                subject,
                &index,
                (parts, billable),
                &mut work,
                &mut visiting,
                0,
            )
            .expect("the digest must compute for a valid subtree")
        }
        let digest_aaa = digest_for("aaa");
        let digest_bbb = digest_for("bbb");
        assert_ne!(
            digest_aaa, digest_bbb,
            "R2-INF-CANON-01 rework 5 #2: the subtree-annotation digest must differ when only an expression node's own annotation differs"
        );
        assert_eq!(
            digest_aaa,
            digest_for("aaa"),
            "R2-INF-CANON-01 rework 5 #2: the subtree-annotation digest must be deterministic for identical expression annotations"
        );
    }

    /// Rework 5 finding #2 (HIGH): annotation-edge cycles are refused
    /// at encode time. E1 Constraint{expr: E2}, E2 Constraint{expr:
    /// E1}, two tied subjects annotated Constraint{expr: E1}; and a
    /// self-referential variant (twin subjects annotated
    /// Constraint{expr: themselves}). `validate_structure` did not
    /// reject such cycles before CAND-R2-INF-DEC02-OPT-C -- the shapes
    /// encode, decode and validate pre-fix (probe: cyclic image hash
    /// 9663763d..., fixed point holds) -- so the encode-time
    /// `Error::Cycle` refusal is the policy, and this test pins it.
    /// (This test calls `canonical_order` directly, so it still pins
    /// the digest machine's own guard; `validate_structure` refuses
    /// the same cycles earlier on the encode path now.) Only tied
    /// subjects reach this path in this direct call: untied cyclic
    /// shapes are refused earlier on the encode path.
    #[test]
    fn annotation_expression_cycle_is_refused() {
        // Two-node cycle E1 <-> E2.
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let e1 = module.push(Inode::Int(1));
        let e2 = module.push(Inode::Int(1));
        module.annotate(
            e1,
            AnnotationKind::Constraint {
                source: String::new(),
                expr: e2,
            },
        );
        module.annotate(
            e2,
            AnnotationKind::Constraint {
                source: String::new(),
                expr: e1,
            },
        );
        for _ in 0..2 {
            let child = module.push(Inode::Int(1));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: String::new(),
                    expr: e1,
                },
            );
        }
        match canonical_order(module.nodes(), &module, module.annotations()) {
            Err(Error::Cycle { .. }) => {}
            other => panic!(
                "R2-INF-CANON-01 rework 5 #2: the annotation-expression cycle must be refused with Error::Cycle; got {other:?}"
            ),
        }
        // Self-referential variant: twin subjects annotated
        // Constraint{expr: themselves}.
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        for _ in 0..2 {
            let subject = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: String::new(),
                    expr: subject,
                },
            );
        }
        match canonical_order(module.nodes(), &module, module.annotations()) {
            Err(Error::Cycle { .. }) => {}
            other => panic!(
                "R2-INF-CANON-01 rework 5 #2: the self-referential constraint expression must be refused with Error::Cycle; got {other:?}"
            ),
        }
    }

    /// Rework 5 finding #5 (LOW): `canonical_order` dedups the
    /// annotation list it is given, so a duplicated list orders the
    /// same as the deduped list. The dedup contract used to live only
    /// in `prepare`; a duplicated annotation shifted the later parts
    /// by one position in the tie-break key and could flip the order
    /// of tied subjects (here S1 = ["a","x"], S2 = ["a","b"]: deduped
    /// S2 sorts first, but with S1's "a" duplicated S1's second part
    /// becomes "a" and S1 sorts first).
    #[test]
    fn canonical_order_dedups_a_duplicated_annotation_list() {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let mut subjects = Vec::new();
        for _ in 0..2 {
            let child = module.push(Inode::Int(1));
            let subject = module.push(Inode::Array {
                elements: vec![child],
            });
            subjects.push(subject);
        }
        module.annotate(subjects[0], AnnotationKind::Intent("a".to_string()));
        module.annotate(subjects[0], AnnotationKind::Intent("x".to_string()));
        module.annotate(subjects[1], AnnotationKind::Intent("a".to_string()));
        module.annotate(subjects[1], AnnotationKind::Intent("b".to_string()));
        let deduped = canonical_order(module.nodes(), &module, module.annotations())
            .expect("order must compute");
        let mut duplicated = module.annotations().to_vec();
        duplicated.push(Annotation {
            node: subjects[0],
            kind: AnnotationKind::Intent("a".to_string()),
        });
        let with_dup =
            canonical_order(module.nodes(), &module, &duplicated).expect("order must compute");
        assert_eq!(
            deduped, with_dup,
            "R2-INF-CANON-01 rework 5 #5: canonical_order must order a duplicated annotation list exactly like the deduped list"
        );
        // The deduped order itself is S2 before S1: the tied subjects
        // differ only in their second annotation part ("b" < "x").
        assert_eq!(
            deduped[1], subjects[1],
            "R2-INF-CANON-01 rework 5 #5: the deduped order must place the \"b\" subject first"
        );
    }
    /// Rework 6 finding #6 (LOW): `KeyWork::secret_digests` is inserted
    /// unconditionally and never charged for a zero-length secret, so a
    /// tied subject with up to `max_secrets` (1M default) zero-length
    /// secrets fills ~50-70 MB at ~1 byte charged per node, outside the
    /// documented 64/80 MiB proof envelope. 40,000 distinct empty
    /// secrets rendered framed through one pass must leave at most
    /// `MAX_PASS_DIGEST_MEMO_ENTRIES` memo entries (the same cap as the
    /// other two pass memos); pre-fix the memo holds all 40,000. The
    /// renders must still carry the right digest for every secret -- the
    /// cap only drops the memo entry, never the hash. The digest path
    /// (`digest_own`, via `subtree_digest`) is pinned the same way with
    /// a fresh pass.
    #[test]
    fn secret_digests_memo_is_bounded() {
        let empty_hex = crate::ir::hash_hex(blake3::hash(b"").as_bytes());
        // Render path: 40,000 distinct empty-secret nodes, one pass.
        let mut work = KeyWork::new();
        let nodes: Vec<Inode> = (0..40_000)
            .map(|_| Inode::Secret(SecretBytes::from("")))
            .collect();
        for (index, _) in nodes.iter().enumerate() {
            let rendered = render_key_exact(&nodes, NodeId(index as u32), true, 1 << 20, &mut work)
                .expect("the render must succeed")
                .expect("the empty-secret render must fit");
            assert!(
                rendered.contains(&empty_hex),
                "R2-INF-CANON-01 rework 6 #6: the framed render of an empty secret must carry the blake3 of the empty string"
            );
        }
        assert!(
            work.secret_digests.len() <= MAX_PASS_DIGEST_MEMO_ENTRIES,
            "R2-INF-CANON-01 rework 6 #6: the secret-digest memo held {} entries for 40,000 empty secrets; it must stay within the pass-memo cap of {}",
            work.secret_digests.len(),
            MAX_PASS_DIGEST_MEMO_ENTRIES
        );
        // Digest path: one table holding 40,000 empty secrets, one pass.
        let mut fields = Vec::with_capacity(40_000);
        for index in 0..40_000 {
            fields.push((format!("f{index}"), NodeId(index as u32)));
        }
        let mut digest_nodes = nodes;
        digest_nodes.push(Inode::Table { fields });
        let table = NodeId((digest_nodes.len() - 1) as u32);
        let mut work = KeyWork::new();
        let _digest = subtree_digest(&digest_nodes, table, true, &mut work)
            .expect("the digest must compute for a valid subtree");
        assert!(
            work.secret_digests.len() <= MAX_PASS_DIGEST_MEMO_ENTRIES,
            "R2-INF-CANON-01 rework 6 #6: the secret-digest memo held {} entries on the digest path; it must stay within the pass-memo cap of {}",
            work.secret_digests.len(),
            MAX_PASS_DIGEST_MEMO_ENTRIES
        );
    }

    /// Rework 6 finding #8 (LOW): the parts-bytes counter is a thread
    /// high-water mark, so an assertion on it is meaningless unless the
    /// test resets it first. This test proves the reset works: note a
    /// huge value (simulating an earlier test on this thread having
    /// built large parts), reset, read 0, then run one small signature
    /// call and assert the max is that call's bytes only -- not the
    /// noted 100 MB.
    #[test]
    fn max_annotation_signature_parts_bytes_is_scoped_by_reset() {
        note_annotation_signature_parts_bytes(100_000_000);
        reset_max_annotation_signature_parts_bytes();
        assert_eq!(
            max_annotation_signature_parts_bytes(),
            0,
            "R2-INF-CANON-01 rework 6 #8: the reset must clear the thread high-water mark"
        );
        // One small signature call: a subject with a single short Intent.
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let subject = module.push(Inode::Array {
            elements: vec![root],
        });
        module.annotate(subject, AnnotationKind::Intent("s".to_string()));
        let mut index: std::collections::HashMap<NodeId, Vec<&Annotation>> =
            std::collections::HashMap::new();
        for ann in module.annotations() {
            index.entry(ann.node).or_default().push(ann);
        }
        let mut work = KeyWork::new();
        let mut visiting = std::collections::HashSet::new();
        let (parts, _) =
            annotation_signature(module.nodes(), &index, subject, &mut work, &mut visiting, 0)
                .expect("the small signature must build");
        assert_eq!(
            parts,
            vec!["i:s".to_string()],
            "R2-INF-CANON-01 rework 6 #8: the small signature must be one part"
        );
        assert_eq!(
            max_annotation_signature_parts_bytes(),
            "i:s".len(),
            "R2-INF-CANON-01 rework 6 #8: after the reset, the max must be this call's bytes only, not the noted 100 MB"
        );
    }

    /// The pending constraint holds no source text (rework 10
    /// finding #4, LOW -- the structural replacement for rework 9
    /// finding #2's re-read counter).
    ///
    /// Rework 9's `PENDING_CONSTRAINT_SOURCE_REBORROWED_BYTES`
    /// counter only proved a note call with the right length
    /// occurred: re-adding `source: String` to `PendingConstraint`
    /// and calling the note with `pending.source.len()` still yielded
    /// 129 x 512 KiB and passed, while reintroducing the 129 x 512 KiB
    /// retention. The counter is deleted (a gate that cannot fail is
    /// worse than none); the property is now structural and asserted
    /// at COMPILE time: `PendingConstraint` must hold exactly one
    /// `NodeId` and one `String` (the expression and its render) --
    /// no room for a retained source. The size is compared against a
    /// reference struct with the same fields, never a hardcoded byte
    /// count, so the gate survives platform layout changes; a `bool`
    /// flag could still hide in padding, but no string-sized
    /// retention can. The interleaved 128-level chain with a 512 KiB
    /// shared source still orders: it is the retention-hazard shape,
    /// and the re-read path must keep working at scale.
    // The fields are never read: the struct exists only to mirror
    // `PendingConstraint`'s layout for the size assertion below, so the
    // dead-code lint is silenced deliberately, not by accident.
    #[allow(dead_code)]
    struct PendingConstraintShape {
        expr: NodeId,
        rendered: String,
    }
    const _: () = assert!(
        std::mem::size_of::<PendingConstraint>() == std::mem::size_of::<PendingConstraintShape>()
    );
    #[test]
    fn pending_constraint_holds_no_source_text() {
        fn interleaved_chain_module(levels: usize, source_len: usize) -> InfinityModule {
            let source = "x".repeat(source_len);
            let mut module = InfinityModule::new();
            let root = module.push(Inode::Int(0));
            module.set_root(Some(root));
            let s0 = module.push(Inode::Array {
                elements: vec![root],
            });
            let s1 = module.push(Inode::Array {
                elements: vec![root],
            });
            let mut e = Vec::with_capacity(levels);
            let mut c = Vec::with_capacity(levels);
            for i in 0..levels {
                c.push(module.push(Inode::Int(i as i64)));
                e.push(module.push(Inode::Array {
                    elements: vec![c[i]],
                }));
            }
            for subject in [s0, s1] {
                module.annotate(
                    subject,
                    AnnotationKind::Constraint {
                        source: source.clone(),
                        expr: e[0],
                    },
                );
            }
            for i in 0..levels - 1 {
                module.annotate(
                    c[i],
                    AnnotationKind::Constraint {
                        source: source.clone(),
                        expr: e[i + 1],
                    },
                );
            }
            module
        }
        assert_eq!(
            std::mem::size_of::<PendingConstraint>(),
            std::mem::size_of::<PendingConstraintShape>(),
            "R2-INF-CANON-01 rework 10 #4: PendingConstraint must hold exactly one NodeId and one String -- a re-added source field grows it and must fail here"
        );
        let module = interleaved_chain_module(128, 512 << 10);
        let _ = canonical_order(module.nodes(), &module, module.annotations())
            .expect("the interleaved 128-level chain with a 512 KiB shared source must order");
    }

    /// Rework 10 finding #1 (HIGH): annotation signatures were
    /// rebuilt per tied subject with no pass memo, and the work
    /// budget was charged only once -- K subjects sharing one
    /// large-part expression rebuilt its 63 MiB part K times on the
    /// default decode path. After the fix the constraint arm
    /// short-circuits on the memoised subtree-annotation digest and
    /// builds the part inline, so the expression's part is built once
    /// per pass -- and the exprs tie-break dedups to one entry per
    /// distinct expression, so the shared expression is not evaluated
    /// as a root a second time there. This test uses K = 3 subjects
    /// sharing one 63 MiB Intent expression (the review's exploit
    /// size): pre-fix the pass builds 4 x 63 MiB = 252 MiB of parts
    /// (three subject rebuilds plus one root evaluation of the shared
    /// expression in the exprs tie-break); post-fix it builds ~63 MiB.
    /// The counter is the pass total noted in `SigFrame::retain`
    /// (every part built flows through it), asserted against
    /// `MAX_KEY_WORK_BYTES` -- the same bound the budget enforces.
    /// Rework 11 finding #2 (LOW): the upper bound alone is vacuous --
    /// if a regression stops the three subjects tying (or stops the
    /// expression signature being evaluated), `built == 0` and the
    /// assertion passes. The lower bound below pins that the pass
    /// really built one 63 MiB part: the test is load-bearing only
    /// while the tie group exists.
    #[test]
    fn shared_large_part_expression_is_built_once_per_pass() {
        reset_annotation_signature_part_bytes_built();
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Int(0));
        module.set_root(Some(root));
        let expr = module.push(Inode::Int(0));
        module.annotate(expr, AnnotationKind::Intent("A".repeat(63 << 20)));
        for _ in 0..3 {
            let subject = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                subject,
                AnnotationKind::Constraint {
                    source: String::new(),
                    expr,
                },
            );
        }
        let _ = canonical_order(module.nodes(), &module, module.annotations())
            .expect("the three-subject tie group sharing one 63 MiB expression must order");
        let built = annotation_signature_part_bytes_built();
        println!("rework 10 #1: built {built} part bytes");
        assert!(
            built <= MAX_KEY_WORK_BYTES,
            "R2-INF-CANON-01 rework 10 #1: the pass built {built} signature-part bytes, over the {MAX_KEY_WORK_BYTES}-byte key-work budget (three tied subjects sharing one 63 MiB expression rebuilt it once each, plus once more as an exprs root)"
        );
        assert!(
            built >= (63 << 20),
            "R2-INF-CANON-01 rework 11 #2: the pass built only {built} signature-part bytes, under one 63 MiB part -- the three-subject tie group must have disappeared and the upper bound passes vacuously"
        );
    }

    /// Rework 11 finding #1 (HIGH): the incoming-annotation-reference
    /// digest distinguishes two content-equal, annotation-equal nodes
    /// referenced asymmetrically by other annotations. The two `Int(7)`
    /// nodes below tie on every outgoing component (render, own and
    /// descendant annotations, sharing), so pre-fix their tie-break keys
    /// were identical up to the arena-id fallback. This test pins the
    /// key material directly: the node referenced by `p` + `r` and the
    /// node referenced by `q` have different incoming digests, and each
    /// node's digest is the same in both arena orders (the digest is
    /// content-derived, never arena-derived). It also pins the
    /// end-to-end order: `canonical_order` returns the same content
    /// order for both builds, with each node identified by the sources
    /// of the constraints that point at it. The negative control (N1)
    /// removes the digest from the framed key, and this test then fails
    /// at the order assertion (the digest-differ assertions still pass
    /// -- the helper is intact; only its use in the key is removed).
    #[test]
    fn incoming_annotation_reference_digest_distinguishes_asymmetric_referrers() {
        fn build(swapped: bool) -> InfinityModule {
            let mut module = InfinityModule::new();
            let root = module.push(Inode::Int(0));
            module.set_root(Some(root));
            let first = module.push(Inode::Int(7));
            module.annotate(first, AnnotationKind::Intent("E".to_string()));
            let second = module.push(Inode::Int(7));
            module.annotate(second, AnnotationKind::Intent("E".to_string()));
            let (first, second) = if swapped {
                (second, first)
            } else {
                (first, second)
            };
            let a = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                a,
                AnnotationKind::Constraint {
                    source: "p".to_string(),
                    expr: first,
                },
            );
            let b = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                b,
                AnnotationKind::Constraint {
                    source: "q".to_string(),
                    expr: second,
                },
            );
            module.annotate(
                b,
                AnnotationKind::Constraint {
                    source: "r".to_string(),
                    expr: first,
                },
            );
            module
        }
        // The digest of the node a constraint `source` points at, built
        // the way `canonical_order` builds it: the per-subject index
        // and the inverted incoming index; the helper renders each
        // referrer's framed key itself (rework 12 finding F1).
        fn digest_for(module: &InfinityModule, source: &str) -> [u8; 32] {
            let mut annotation_index: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotation in module.annotations() {
                annotation_index
                    .entry(annotation.node)
                    .or_default()
                    .push(annotation);
            }
            let mut incoming: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotations in annotation_index.values() {
                for annotation in annotations {
                    if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                        incoming.entry(*expr).or_default().push(annotation);
                    }
                }
            }
            let mut work = KeyWork::new();
            let target = module
                .annotations()
                .iter()
                .find_map(|annotation| match &annotation.kind {
                    AnnotationKind::Constraint { source: s, expr } if s == source => Some(*expr),
                    _ => None,
                })
                .expect("the source must point at a node");
            incoming_annotation_reference_digest(&incoming, module.nodes(), target, &mut work)
                .expect("the digest must compute")
        }
        let forward = build(false);
        let reversed = build(true);
        let forward_pr = digest_for(&forward, "p");
        let forward_q = digest_for(&forward, "q");
        let reversed_pr = digest_for(&reversed, "p");
        let reversed_q = digest_for(&reversed, "q");
        assert_ne!(
            forward_pr, forward_q,
            "R2-INF-CANON-01 rework 11 #1: the node referenced by `p` + `r` and the node referenced by `q` must have different incoming digests"
        );
        assert_ne!(
            reversed_pr, reversed_q,
            "R2-INF-CANON-01 rework 11 #1: the node referenced by `p` + `r` and the node referenced by `q` must have different incoming digests (swapped build)"
        );
        assert_eq!(
            forward_pr, reversed_pr,
            "R2-INF-CANON-01 rework 11 #1: one logical node's incoming digest must be the same in both arena orders"
        );
        assert_eq!(
            forward_q, reversed_q,
            "R2-INF-CANON-01 rework 11 #1: one logical node's incoming digest must be the same in both arena orders"
        );
        // End-to-end at unit level: the canonical order agrees by
        // content, each node identified by the sources of the
        // constraints that point at it.
        let order_of = |module: &InfinityModule| -> Vec<String> {
            canonical_order(module.nodes(), module, module.annotations())
                .expect("the malleability module must order")
                .iter()
                .map(|id| {
                    let mut sources: Vec<&str> = module
                        .annotations()
                        .iter()
                        .filter_map(|annotation| match &annotation.kind {
                            AnnotationKind::Constraint { source, expr } if *expr == *id => {
                                Some(source.as_str())
                            }
                            _ => None,
                        })
                        .collect();
                    sources.sort();
                    format!("{:?}|{}", module.nodes()[id.index()], sources.join(","))
                })
                .collect()
        };
        assert_eq!(
            order_of(&forward),
            order_of(&reversed),
            "R2-INF-CANON-01 rework 11 #1: canonical_order must return the same content order for both arena orders"
        );
    }

    /// Rework 12 finding F1 (HIGH), digest level: the incoming digest
    /// must identify a referrer by its FRAMED key, never its primary
    /// key. The encode-level test p27
    /// (`tests/r2_inf_canon_01_tests.rs`) cannot discriminate the two:
    /// with the primary key the two referents still tie, and the
    /// rework-12 F2 symmetric-group canonicalisation then picks the
    /// same annotation table for both builds, so p27 passes either
    /// way. This test pins the digest itself: two referrers whose
    /// primary keys are equal but whose framed keys differ must give
    /// their two subjects DIFFERENT incoming digests. The negative
    /// control (N-F1) restores the primary key in the digest, and this
    /// test then fails at the `assert_ne!` below. Two referrer shapes:
    /// (a) a different secret at the same field, (b) the same two
    /// secrets in swapped positions.
    #[test]
    fn incoming_digest_uses_the_referrer_framed_key() {
        // The digest of one subject, built the way `canonical_order`
        // builds it: the per-subject index and the inverted incoming
        // index; the helper renders each referrer's framed key itself.
        fn digest_of(module: &InfinityModule, subject: NodeId) -> [u8; 32] {
            let mut annotation_index: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotation in module.annotations() {
                annotation_index
                    .entry(annotation.node)
                    .or_default()
                    .push(annotation);
            }
            let mut incoming: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotations in annotation_index.values() {
                for annotation in annotations {
                    if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                        incoming.entry(*expr).or_default().push(annotation);
                    }
                }
            }
            let mut work = KeyWork::new();
            incoming_annotation_reference_digest(&incoming, module.nodes(), subject, &mut work)
                .expect("the digest must compute")
        }
        fn check(
            module: &InfinityModule,
            first: NodeId,
            second: NodeId,
            r1: NodeId,
            r2: NodeId,
            what: &str,
        ) {
            assert_eq!(
                content_key(module.nodes(), r1, &mut KeyWork::new())
                    .expect("the referrer must key"),
                content_key(module.nodes(), r2, &mut KeyWork::new())
                    .expect("the referrer must key"),
                "setup: the two referrers must share one primary key ({what})"
            );
            assert_ne!(
                content_key_framed(module.nodes(), r1, &mut KeyWork::new())
                    .expect("the referrer must key framed"),
                content_key_framed(module.nodes(), r2, &mut KeyWork::new())
                    .expect("the referrer must key framed"),
                "setup: the two referrers must have different framed keys ({what})"
            );
            assert_ne!(
                digest_of(module, first),
                digest_of(module, second),
                "R2-INF-CANON-01 rework 12 F1: referrers differing only in secret placement must give different incoming digests ({what})"
            );
        }
        // (a) A different secret at the same field.
        {
            let mut module = InfinityModule::new();
            let root = module.push(Inode::Int(0));
            module.set_root(Some(root));
            let first = module.push(Inode::Int(7));
            module.annotate(first, AnnotationKind::Intent("E".to_string()));
            let second = module.push(Inode::Int(7));
            module.annotate(second, AnnotationKind::Intent("E".to_string()));
            let build_table = |module: &mut InfinityModule, secret: &str| {
                let s = module.push(Inode::Secret(SecretBytes::from(secret)));
                module.push(Inode::Table {
                    fields: vec![("a".to_string(), s)],
                })
            };
            let r_x = build_table(&mut module, "secret-X-value-001");
            let r_y = build_table(&mut module, "secret-Y-value-001");
            module.annotate(
                r_x,
                AnnotationKind::Constraint {
                    source: "p".to_string(),
                    expr: first,
                },
            );
            module.annotate(
                r_y,
                AnnotationKind::Constraint {
                    source: "p".to_string(),
                    expr: second,
                },
            );
            check(&module, first, second, r_x, r_y, "secret-value referrers");
        }
        // (b) The same two secrets in swapped positions.
        {
            let mut module = InfinityModule::new();
            let root = module.push(Inode::Int(0));
            module.set_root(Some(root));
            let first = module.push(Inode::Int(7));
            module.annotate(first, AnnotationKind::Intent("E".to_string()));
            let second = module.push(Inode::Int(7));
            module.annotate(second, AnnotationKind::Intent("E".to_string()));
            let build_array = |module: &mut InfinityModule, a: &str, b: &str| {
                let s1 = module.push(Inode::Secret(SecretBytes::from(a)));
                let s2 = module.push(Inode::Secret(SecretBytes::from(b)));
                module.push(Inode::Array {
                    elements: vec![s1, s2],
                })
            };
            let r_xy = build_array(&mut module, "secret-X-value-001", "secret-Y-value-001");
            let r_yx = build_array(&mut module, "secret-Y-value-001", "secret-X-value-001");
            module.annotate(
                r_xy,
                AnnotationKind::Constraint {
                    source: "p".to_string(),
                    expr: first,
                },
            );
            module.annotate(
                r_yx,
                AnnotationKind::Constraint {
                    source: "p".to_string(),
                    expr: second,
                },
            );
            check(
                &module,
                first,
                second,
                r_xy,
                r_yx,
                "secret-position referrers",
            );
        }
    }

    /// Rework 10 finding #2 (MEDIUM): `AnnotationDigestTask::new`
    /// hashed the root parts BEFORE the entry step's cycle/memo
    /// checks, so every memo hit paid an uncharged hash of up to one
    /// key cap. After the fix the parts are moved into the task and
    /// the root frame is built lazily at entry, after the checks --
    /// a memo hit hashes nothing. This test calls
    /// `subtree_annotation_digest` twice on the same root (same
    /// `KeyWork`, so the second call is a pass-memo hit) and asserts
    /// the root-frame hash counter grows by exactly the root parts
    /// bytes on the first call and not at all on the second. The
    /// first-call assertion is load-bearing: it proves the counter
    /// measures the real hash (a counter that stayed 0 throughout
    /// would pass the second assertion vacuously). The shape has no
    /// constraint expressions, so no nested digest task can add to
    /// the counter -- the first call's total is exactly the root's
    /// parts.
    #[test]
    fn digest_task_hashes_no_root_parts_on_a_memo_hit() {
        fn build_index(
            annotations: &[Annotation],
        ) -> std::collections::HashMap<NodeId, Vec<&Annotation>> {
            let mut index: std::collections::HashMap<NodeId, Vec<&Annotation>> =
                std::collections::HashMap::new();
            for annotation in annotations {
                index.entry(annotation.node).or_default().push(annotation);
            }
            index
        }
        let nodes = vec![
            Inode::Int(0),
            Inode::Array {
                elements: vec![NodeId(0)],
            },
        ];
        let subject = NodeId(1);
        let annotations = vec![Annotation {
            node: subject,
            kind: AnnotationKind::Intent("t".repeat(1 << 20)),
        }];
        let index = build_index(&annotations);
        let mut work = KeyWork::new();
        let mut visiting = std::collections::HashSet::new();
        let (parts, billable) =
            annotation_signature(&nodes, &index, subject, &mut work, &mut visiting, 0)
                .expect("the root parts must build");
        let expected: usize = parts.iter().map(String::len).sum();
        reset_subtree_digest_root_frame_hashed_bytes();
        let digest = subtree_annotation_digest(
            &nodes,
            subject,
            &index,
            (parts, billable),
            &mut work,
            &mut visiting,
            0,
        )
        .expect("the digest must compute for a valid subtree");
        let after_first = subtree_digest_root_frame_hashed_bytes();
        println!("rework 10 #2: hashed {after_first} root-frame bytes on the first digest");
        assert_eq!(
            after_first, expected,
            "R2-INF-CANON-01 rework 10 #2: the first digest must hash exactly the root parts bytes ({expected}); the counter must measure the real hash"
        );
        // Second call, same work: the signature is rebuilt (fresh
        // parts), but the digest entry step hits the pass memo and
        // returns before building any frame -- the counter must not
        // move, and the returned digest must be the memoised one.
        let (parts, billable) =
            annotation_signature(&nodes, &index, subject, &mut work, &mut visiting, 0)
                .expect("the root parts must build a second time");
        let digest2 = subtree_annotation_digest(
            &nodes,
            subject,
            &index,
            (parts, billable),
            &mut work,
            &mut visiting,
            0,
        )
        .expect("the memo-hit digest must compute for a valid subtree");
        assert_eq!(
            digest2, digest,
            "R2-INF-CANON-01 rework 10 #2: the memo-hit digest must be the memoised digest"
        );
        let after_second = subtree_digest_root_frame_hashed_bytes();
        println!("rework 10 #2: hashed {after_second} root-frame bytes after the memo hit");
        assert_eq!(
            after_second, after_first,
            "R2-INF-CANON-01 rework 10 #2: the memo-hit digest must hash zero additional root-parts bytes"
        );
    }

    /// Rework 9 finding #4 (LOW): the encoder sweep paid full-graph
    /// cost for annotation-free modules (CSR arrays, two
    /// incoming/queue pairs, two `children()` walks per node).
    /// After the fix it returns at once when no annotation is a
    /// constraint. This test proves the skip (zero sweeps for an
    /// Intent-only module) and the guard (one sweep for a module
    /// with a constraint) through `prepare`, which is the sweep's
    /// only caller.
    #[test]
    fn annotation_free_module_skips_the_encoder_sweep() {
        // Rework 6 finding #8 (LOW): reset the thread counter first.
        reset_annotation_graph_sweeps();
        // Intent-only module: the sweep must not run.
        let mut free = InfinityModule::new();
        let froot = free.push(Inode::Int(0));
        free.set_root(Some(froot));
        let fsubject = free.push(Inode::Array {
            elements: vec![froot],
        });
        free.annotate(fsubject, AnnotationKind::Intent("s".to_string()));
        let _ = prepare(&free).expect("the Intent-only module must prepare");
        assert_eq!(
            annotation_graph_sweeps(),
            0,
            "R2-INF-CANON-01 rework 9 #4: the annotation-free encode must skip the encoder sweep entirely"
        );
        // Constrained module: the sweep must run (the counter itself must work).
        reset_annotation_graph_sweeps();
        let mut constrained = InfinityModule::new();
        let croot = constrained.push(Inode::Int(0));
        constrained.set_root(Some(croot));
        let csubject = constrained.push(Inode::Array {
            elements: vec![croot],
        });
        constrained.annotate(
            csubject,
            AnnotationKind::Constraint {
                source: String::new(),
                expr: croot,
            },
        );
        let _ = prepare(&constrained).expect("the constrained module must prepare");
        assert_eq!(
            annotation_graph_sweeps(),
            1,
            "R2-INF-CANON-01 rework 9 #4: the constrained encode must still run the encoder sweep (the counter itself must work)"
        );
    }

    /// Rework 11 finding #3 (LOW): the observable gate for rework 10
    /// finding #7 -- `prepare`'s remap must MOVE each annotation text
    /// on the no-secrets branch and CLONE it on the secrets-present
    /// branch. p25 (`tests/r2_inf_canon_01_tests.rs`) is a round-trip
    /// smoke test only: the move-vs-clone change is unobservable from
    /// the remapped list, so p25 would pass on the pre-fix code
    /// identically. This test asserts the test-only counters on one
    /// `prepare` per branch, with an 8 MiB Intent: no-secrets moves
    /// one annotation and clones nothing, and secrets-present moves
    /// nothing and clones exactly the text. (Rework 12 finding F5,
    /// LOW: the rework-11 clone-bytes assertion on the no-secrets
    /// branch was vacuous -- the counter is never noted on that
    /// branch, so it reads 0 whether the branch moves or clones.
    /// The moved counter is what gates that half.) The counters are
    /// thread totals, so they are reset before each measured `prepare`.
    #[test]
    fn prepare_remap_moves_text_without_secrets_and_clones_it_with_secrets() {
        let text = "t".repeat(8 << 20);
        // No-secrets branch (the move branch).
        let mut plain = InfinityModule::new();
        let root = plain.push(Inode::Int(0));
        plain.set_root(Some(root));
        let subject = plain.push(Inode::Array {
            elements: vec![root],
        });
        plain.annotate(subject, AnnotationKind::Intent(text.clone()));
        reset_remap_annotation_cloned_bytes();
        reset_remap_annotation_moved();
        let _ = prepare(&plain).expect("the plain module must prepare");
        assert_eq!(
            remap_annotation_moved(),
            1,
            "R2-INF-CANON-01 rework 12 F5: the no-secrets remap must move the one annotation"
        );
        assert_eq!(
            remap_annotation_cloned_bytes(),
            0,
            "R2-INF-CANON-01 rework 11 #3: the no-secrets remap must clone nothing"
        );
        // Secrets-present branch (the clone branch): the secret literal
        // does not occur in the text, so redaction must leave it alone.
        // The secret node is a content child of the subject, so the
        // module stays reachable.
        let mut secreted = InfinityModule::new();
        let root = secreted.push(Inode::Int(0));
        secreted.set_root(Some(root));
        let secret = secreted.push(Inode::Secret(SecretBytes::from(
            "does-not-occur-in-the-text",
        )));
        let subject = secreted.push(Inode::Array {
            elements: vec![root, secret],
        });
        secreted.annotate(subject, AnnotationKind::Intent(text.clone()));
        reset_remap_annotation_cloned_bytes();
        reset_remap_annotation_moved();
        let _ = prepare(&secreted).expect("the secreted module must prepare");
        assert_eq!(
            remap_annotation_moved(),
            0,
            "R2-INF-CANON-01 rework 12 F5: the secrets-present remap must move nothing"
        );
        assert_eq!(
            remap_annotation_cloned_bytes(),
            text.len(),
            "R2-INF-CANON-01 rework 11 #3: the secrets-present remap must clone exactly the annotation text"
        );
    }

    /// Rework 11 finding #4 (LOW): the memo-hit depth behaviour of
    /// `canonical_order` itself. The rework-10 comment described an
    /// accepted accept/refuse divergence for the memoised-depth
    /// short-circuit, but `prepare` runs `check_annotation_graph`
    /// sweep 2 (a global weighted longest-path, cap 128) before
    /// `canonical_order`, so the divergence is defence in depth,
    /// unreachable from `prepare`. This test pins the behaviour
    /// directly: a shared expression whose subtree is 128 annotation
    /// edges deep, reached at depth 1 by one tied subject and at depth
    /// 2 (through one extra subject) by a second tied subject. A fresh
    /// evaluation from the second subject would push a frame at depth
    /// 129 and refuse; the memo hit accepts, so `canonical_order`
    /// orders the module. `prepare` on the same module refuses with
    /// `infinity/limit` (`annotation depth`), proving the shape never
    /// reaches `canonical_order` through any public path.
    #[test]
    fn memoised_subtree_accepts_a_deeper_second_reference() {
        fn deep_reference_module() -> InfinityModule {
            let mut module = InfinityModule::new();
            let root = module.push(Inode::Int(0));
            module.set_root(Some(root));
            // The shared expression: e[0] of a 128-level interleaved
            // chain (127 annotation edges below it).
            let mut c = Vec::with_capacity(128);
            let mut e = Vec::with_capacity(128);
            for i in 0..128 {
                c.push(module.push(Inode::Int(i as i64)));
                e.push(module.push(Inode::Array {
                    elements: vec![c[i]],
                }));
            }
            for i in 0..127 {
                module.annotate(
                    c[i],
                    AnnotationKind::Constraint {
                        source: String::new(),
                        expr: e[i + 1],
                    },
                );
            }
            // First tied subject: references e[0] directly (depth 1).
            let s1 = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                s1,
                AnnotationKind::Constraint {
                    source: "shallow".to_string(),
                    expr: e[0],
                },
            );
            // Second tied subject: references e[0] through one extra
            // subject M (depth 2). M has different content, so it is
            // a singleton tie group and is never evaluated itself --
            // the memo hit happens in M's frame, not in S2's.
            let other = module.push(Inode::Int(1));
            let m = module.push(Inode::Array {
                elements: vec![other],
            });
            module.annotate(
                m,
                AnnotationKind::Constraint {
                    source: "mid".to_string(),
                    expr: e[0],
                },
            );
            let s2 = module.push(Inode::Array {
                elements: vec![root],
            });
            module.annotate(
                s2,
                AnnotationKind::Constraint {
                    source: "deep".to_string(),
                    expr: m,
                },
            );
            module
        }
        let module = deep_reference_module();
        let _ = canonical_order(module.nodes(), &module, module.annotations())
            .expect("the memo-hit order must succeed at the 128 cap");
        match prepare(&module) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(
                    kind, "annotation depth",
                    "R2-INF-CANON-01 rework 11 #4: prepare must refuse the 129-edge shape on the annotation-depth limit"
                );
                assert_eq!(
                    limit, MAX_ANNOTATION_SIGNATURE_DEPTH as u64,
                    "R2-INF-CANON-01 rework 11 #4: prepare must refuse at the 128 cap"
                );
            }
            Ok(_) => panic!(
                "R2-INF-CANON-01 rework 11 #4: prepare must refuse the 129-edge shape with infinity/limit (annotation depth); got Ok"
            ),
            Err(other) => panic!(
                "R2-INF-CANON-01 rework 11 #4: prepare must refuse the 129-edge shape with infinity/limit (annotation depth); got {other:?}"
            ),
        }
    }
}

#[cfg(test)]
mod fragment_scan_budget_tests {
    use super::{
        check_fragment_count, contains_chunked_fragments, contains_fragment, contains_fragment_any,
        promote_secret_locators, reject_chunked_fragments_across_heap, reject_fragments_in_labels,
        Error, MAX_FRAGMENT_COUNT, MAX_FRAGMENT_SCAN_BYTES,
    };
    use crate::ir::{InfinityModule, Inode, InterpPart, NodeId};

    /// One 9-byte fragment and one 11-byte label holding no fragment.
    ///
    /// Charge per label through `contains_fragment`: the first pass
    /// charges 11 + 9 = 20, the chunk pass charges 20 again, and the
    /// counting loop finds no match -- 40 per label. The budget tests
    /// below are written against that arithmetic; if the charge rule
    /// changes, they fail loudly instead of passing vacuously.
    fn one_fragment_one_label() -> (Vec<(NodeId, String)>, Vec<Inode>) {
        (
            vec![(NodeId(0), "frag-aaaa".to_string())],
            vec![Inode::Str("plain-label".to_string())],
        )
    }

    fn assert_fragment_scan_limit(error: Error) {
        match error {
            Error::Limit { kind, limit } => {
                assert_eq!(kind, "fragment scan", "the veto refuses as a fragment scan");
                assert_eq!(
                    limit, MAX_FRAGMENT_SCAN_BYTES as u64,
                    "the budget refusal carries the scan budget"
                );
            }
            other => panic!("expected infinity/limit (fragment scan); got {other:?}"),
        }
    }

    #[test]
    fn fragment_scan_budget_refuses_when_exhausted() {
        let (fragments, mut nodes) = one_fragment_one_label();
        nodes.push(Inode::Str("other-label".to_string()));
        // Two labels cost 80; a budget of 40 is spent by the first.
        let budget = std::cell::Cell::new(40);
        let error = reject_fragments_in_labels(&nodes, &[], &[], &fragments, &budget)
            .expect_err("the second label must exhaust the budget");
        assert_fragment_scan_limit(error);
        // Control: the same module passes with the real budget.
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        reject_fragments_in_labels(&nodes, &[], &[], &fragments, &budget)
            .expect("no label holds a fragment");
    }

    #[test]
    fn one_more_label_or_fragment_trips_the_budget() {
        // Mutation fail-closed (CAND-CANON03-NF-R1-F1): a module that
        // fits exactly under a small budget must refuse when one label
        // -- or one fragment -- is added.
        let (fragments, nodes) = one_fragment_one_label();
        let budget = std::cell::Cell::new(40);
        reject_fragments_in_labels(&nodes, &[], &[], &fragments, &budget)
            .expect("one label fits exactly in a budget of 40");
        let mut two_labels = nodes.clone();
        two_labels.push(Inode::Str("other-label".to_string()));
        let budget = std::cell::Cell::new(40);
        let error = reject_fragments_in_labels(&two_labels, &[], &[], &fragments, &budget)
            .expect_err("one more label must exhaust the budget");
        assert_fragment_scan_limit(error);
        let mut two_fragments = fragments.clone();
        two_fragments.push((NodeId(1), "frag-bbbb".to_string()));
        let budget = std::cell::Cell::new(40);
        let error = reject_fragments_in_labels(&nodes, &[], &[], &two_fragments, &budget)
            .expect_err("one more fragment must exhaust the budget");
        assert_fragment_scan_limit(error);
    }

    #[test]
    fn fragment_count_cap_boundary_is_pinned() {
        check_fragment_count(MAX_FRAGMENT_COUNT).expect("the cap itself is allowed");
        match check_fragment_count(MAX_FRAGMENT_COUNT + 1) {
            Err(Error::Limit { kind, limit }) => {
                assert_eq!(kind, "fragment scan");
                assert_eq!(limit, MAX_FRAGMENT_COUNT as u64);
            }
            other => panic!("one fragment past the cap must refuse; got {other:?}"),
        }
    }

    #[test]
    fn chunk_rule_still_groups_by_source_after_hashmap_change() {
        // 50 distinct sources, one 5-byte part each, plus a second part
        // for source 0. Two matches from one source refuse; one match
        // each from two sources do not -- the HashMap grouping must
        // preserve the per-source rule exactly.
        let mut fragments: Vec<(NodeId, String)> = Vec::new();
        for index in 0..50u32 {
            fragments.push((NodeId(index), format!("p{index:02}zz")));
        }
        fragments.push((NodeId(0), "q000zz".to_string()));
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            contains_chunked_fragments("xxp00zzyyyq000zzzz", &fragments, &budget)
                .expect("budgeted chunk check"),
            "two counted matches from source 0 must refuse"
        );
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            !contains_chunked_fragments("xxp00zzyyyp01zzzz", &fragments, &budget)
                .expect("budgeted chunk check"),
            "one match each from two sources must not combine"
        );
    }

    #[test]
    fn heap_pass_is_budgeted() {
        let strings = vec!["plain-label".to_string()];
        let fragments = vec![
            (NodeId(0), "abc".to_string()),
            (NodeId(0), "def".to_string()),
        ];
        // One (part, heap entry) scan costs 11 + 3 = 14; a budget of 5
        // is spent before the first scan.
        let budget = std::cell::Cell::new(5);
        let error = reject_chunked_fragments_across_heap(&strings, &fragments, &budget)
            .expect_err("the heap pass must exhaust a tiny budget");
        assert_fragment_scan_limit(error);
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        reject_chunked_fragments_across_heap(&strings, &fragments, &budget)
            .expect("no heap entry holds a fragment");
    }

    #[test]
    fn prose_scan_is_budgeted_and_still_vetoes() {
        let fragments = vec![(NodeId(0), "frag".to_string())];
        // One scan costs 10 + 4 = 14; a budget of 5 is spent first.
        let budget = std::cell::Cell::new(5);
        let error = contains_fragment_any("some prose", &fragments, &budget)
            .expect_err("the prose scan must exhaust a tiny budget");
        assert_fragment_scan_limit(error);
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            !contains_fragment_any("some prose", &fragments, &budget)
                .expect("budgeted prose check"),
            "prose without a fragment still encodes"
        );
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            contains_fragment_any("has frag inside", &fragments, &budget)
                .expect("budgeted prose check"),
            "prose holding a fragment still vetoes"
        );
    }

    #[test]
    fn direct_fragment_check_is_budgeted() {
        let (fragments, nodes) = one_fragment_one_label();
        let text = match &nodes[0] {
            Inode::Str(text) => text.as_str(),
            _ => unreachable!(),
        };
        let budget = std::cell::Cell::new(20);
        let error = contains_fragment(text, &fragments, &budget)
            .expect_err("the chunk pass must exhaust a budget of 20");
        assert_fragment_scan_limit(error);
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            !contains_fragment(text, &fragments, &budget).expect("budgeted fragment check"),
            "a label without a fragment still encodes"
        );
    }

    #[test]
    fn promotion_call_site_allows_exactly_max_fragment_count() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6: pins the promotion
        // call-site arithmetic (canonical.rs:2446:
        // `fragments.len() + literals.len() + 1`) at its exact
        // boundary. One interpolation with MAX_FRAGMENT_COUNT - 1
        // literal parts charges exactly the cap, so the check passes:
        // the promoted list holds exactly MAX_FRAGMENT_COUNT - 1
        // fragments (the skeleton is the empty join, so it is skipped),
        // one `Secret` node is appended per part, and no literal part
        // remains. Charging one more (see the companion end-to-end
        // test) refuses, so the two tests together pin the `+ 1`
        // skeleton term exactly: dropping it would let
        // MAX_FRAGMENT_COUNT parts pass, and adding one more would
        // refuse this module. Empty literals keep the shape cheap: the
        // count is what the call site charges, and an empty part clones
        // no heap bytes.
        let mut module = InfinityModule::new();
        let interp = module.push(Inode::Interpolate {
            parts: (0..MAX_FRAGMENT_COUNT - 1)
                .map(|_| InterpPart::Literal(String::new()))
                .collect(),
        });
        let secret_ref = module.push(Inode::SecretRef { locator: interp });
        let root = module.push(Inode::Array {
            elements: vec![secret_ref],
        });
        module.set_root(Some(root));
        let nodes: Vec<Inode> = module.nodes().to_vec();
        let (out_nodes, fragments) =
            promote_secret_locators(nodes, &module).expect("exactly the cap must promote");
        assert_eq!(
            fragments.len(),
            MAX_FRAGMENT_COUNT - 1,
            "one fragment per literal part; the empty skeleton is skipped"
        );
        assert_eq!(
            out_nodes.len(),
            3 + (MAX_FRAGMENT_COUNT - 1),
            "one Secret node appended per part"
        );
        assert!(
            out_nodes.iter().all(|node| match node {
                Inode::Interpolate { parts } =>
                    parts.iter().all(|part| matches!(part, InterpPart::Expr(_))),
                _ => true,
            }),
            "no literal part may remain after promotion"
        );
    }

    #[test]
    fn chunked_fragment_error_code_is_deterministic_across_repeats() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L5: the per-source counting
        // loop iterated a randomly seeded HashMap, so a boundary budget
        // returned the fragment veto or `Limit` depending on which
        // source was counted first. Sources are now visited in
        // ascending `NodeId` order (`BTreeMap`), so the same call
        // returns the same code every time: 64 fresh calls, one code.
        //
        // Boundary arithmetic (text "abcdefghij", 10 bytes; budget 90):
        // grouping charges 12 + 12 + 19 + 19 = 62, leaving 28.
        // NodeId(0) first: "ab" 12 (counted 1), "cd" 12 (counted 2)
        // -> Ok(true). NodeId(1) first: "abcdefghi" 19 (counted 1),
        // "bcdefghij" 19 > 9 left -> `Limit`. Pre-fix both orders
        // occurred across repeats; post-fix NodeId(0) is always first.
        let fragments = vec![
            (NodeId(0), "ab".to_string()),
            (NodeId(0), "cd".to_string()),
            (NodeId(1), "abcdefghi".to_string()),
            (NodeId(1), "bcdefghij".to_string()),
        ];
        for _ in 0..64 {
            let budget = std::cell::Cell::new(90);
            assert!(
                contains_chunked_fragments("abcdefghij", &fragments, &budget)
                    .expect("boundary chunk check"),
                "two counted matches from source 0 must refuse"
            );
        }
    }

    #[test]
    fn heap_fragment_error_code_is_deterministic_across_repeats() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L5, heap pass: the same
        // HashMap-order hazard as the per-text rule. One 10-byte heap
        // entry, budget 30: NodeId(0) first charges 13 + 13 and reaches
        // two counted matches -> `Encode`; NodeId(1) first charges 19
        // (counted 1) and its second 19 exceeds the 11 left -> `Limit`.
        // Post-fix NodeId(0) is always first, so every call is `Encode`.
        let strings = vec!["abcdefghij".to_string()];
        let fragments = vec![
            (NodeId(0), "abc".to_string()),
            (NodeId(0), "bcd".to_string()),
            (NodeId(1), "abcdefghi".to_string()),
            (NodeId(1), "bcdefghij".to_string()),
        ];
        for _ in 0..64 {
            let budget = std::cell::Cell::new(30);
            match reject_chunked_fragments_across_heap(&strings, &fragments, &budget) {
                Err(Error::Encode(_)) => {}
                other => panic!("expected the fragment Encode refusal every time; got {other:?}"),
            }
        }
    }

    /// `count` distinct 3-byte fragments from one source (base-32
    /// triples over printable ASCII 32..63); `count` must be <= 32768.
    /// Shared by the fragment-dedup regression tests below
    /// (CAND-R2-INF-CANON03-NF-R1-F1-R1-F1).
    fn distinct_three_byte_fragments(count: usize, source: NodeId) -> Vec<(NodeId, String)> {
        assert!(count <= 32_768, "generator caps at 32768 distinct triples");
        (0..count)
            .map(|i| {
                let bytes = [
                    32u8 + ((i >> 10) as u8),
                    32u8 + (((i >> 5) & 31) as u8),
                    32u8 + ((i & 31) as u8),
                ];
                (source, String::from_utf8(bytes.to_vec()).unwrap())
            })
            .collect()
    }

    #[test]
    fn heap_pass_charges_grouping_with_empty_heap() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: the heap pass grouped
        // every fragment with no budget charge at all -- the only
        // charge sat inside `for heap in strings`, so with an empty
        // heap no charge was ever taken and the O(k^2) dedup ran free.
        // Each grouped fragment now charges one unit before it is
        // grouped, so a spent budget refuses before the grouping work.
        // 64 distinct 3-byte fragments, one source, empty heap:
        // budget 64 is exactly enough, budget 63 refuses.
        let fragments = distinct_three_byte_fragments(64, NodeId(0));
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        reject_chunked_fragments_across_heap(&[], &fragments, &budget)
            .expect("empty heap holds no fragment");
        assert_eq!(
            budget.get(),
            MAX_FRAGMENT_SCAN_BYTES - 64,
            "grouping must charge exactly one unit per fragment"
        );
        let budget = std::cell::Cell::new(63);
        let error = reject_chunked_fragments_across_heap(&[], &fragments, &budget)
            .expect_err("63 units cannot group 64 fragments");
        assert_fragment_scan_limit(error);
        for tiny in [0usize, 1usize] {
            let budget = std::cell::Cell::new(tiny);
            let error = reject_chunked_fragments_across_heap(&[], &fragments, &budget)
                .expect_err("a spent budget must refuse before grouping");
            assert_fragment_scan_limit(error);
        }
    }

    #[test]
    fn heap_pass_dedup_is_linear_at_32k_fragments() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: the L6 review measured
        // k=32,000 distinct 3-byte fragments at 5.4 s (release) on the
        // pre-fix loops -- pure quadratic, ~250x from k=8,000. One
        // linear grouping pass must finish this shape in well under a
        // second on any runner; the 2 s bound is generous, not a
        // benchmark (the deterministic charge pin is the test above).
        let fragments = distinct_three_byte_fragments(32_000, NodeId(0));
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        let start = std::time::Instant::now();
        reject_chunked_fragments_across_heap(&[], &fragments, &budget)
            .expect("empty heap holds no fragment");
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "32k distinct fragments took {elapsed:?} (pre-fix: ~5 s release)"
        );
    }

    #[test]
    fn chunked_multiplicity_survives_linear_dedup() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: the linear dedup must
        // preserve the occurrence counting (rework 2, F4) exactly -- a
        // repeated part counts once per occurrence, capped at its
        // multiplicity among the interpolation's parts.
        let fragments = vec![
            (NodeId(0), "ab".to_string()),
            (NodeId(0), "ab".to_string()),
            (NodeId(0), "cd".to_string()),
        ];
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            contains_chunked_fragments("abcdab", &fragments, &budget)
                .expect("budgeted chunk check"),
            "ab occurs twice and cd once: two counted matches must refuse"
        );
        let fragments = vec![(NodeId(0), "ab".to_string()), (NodeId(0), "ab".to_string())];
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            !contains_chunked_fragments("xabx", &fragments, &budget).expect("budgeted chunk check"),
            "one occurrence of a repeated part counts once: must encode"
        );
    }

    #[test]
    fn chunked_grouping_charge_is_one_unit_per_fragment() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: the per-text grouping
        // charges the scan (text 10 bytes + fragment 2 bytes = 12 per
        // fragment) plus one unit per grouped fragment: 26 for the
        // grouping, then 12 + 12 for the counting loop, 50 total.
        let fragments = vec![(NodeId(0), "ab".to_string()), (NodeId(0), "cd".to_string())];
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            contains_chunked_fragments("abcdefghij", &fragments, &budget)
                .expect("budgeted chunk check"),
            "two counted matches from one source must refuse"
        );
        assert_eq!(
            budget.get(),
            MAX_FRAGMENT_SCAN_BYTES - 50,
            "grouping must charge one unit per fragment on top of the scan charges"
        );
    }

    #[test]
    fn chunked_counting_visits_distinct_parts_in_sorted_order() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: within one source the
        // distinct parts are counted in sorted fragment order, so the
        // outcome at a boundary budget is a function of the input
        // alone. Text "aaaaaaaaaabcdzz" (15 bytes) holds all three
        // parts. Grouping charges 25 + 18 + 17 = 60 for the scans plus
        // one unit per grouped fragment = 63, leaving 37 of a budget
        // of 100. Sorted order ("aaaaaaaaaa" < "bcd" < "zz") charges
        // 25 first (counted 1), leaving 12 -- "bcd" (18) then refuses
        // with Limit. In first-appearance order ("zz" first) the same
        // budget returns Ok(true), so this pins the sorted order.
        // 64 repeats: the same code every time.
        let fragments = vec![
            (NodeId(0), "zz".to_string()),
            (NodeId(0), "bcd".to_string()),
            (NodeId(0), "aaaaaaaaaa".to_string()),
        ];
        let text = ["aaaaaaaaaa", "bcd", "zz"].concat();
        assert_eq!(text.len(), 15, "test fixture text must be 15 bytes");
        for _ in 0..64 {
            let budget = std::cell::Cell::new(100);
            let error = contains_chunked_fragments(&text, &fragments, &budget)
                .expect_err("sorted order must refuse at a budget of 100");
            assert_fragment_scan_limit(error);
        }
    }

    #[test]
    fn chunked_counting_is_order_independent_with_a_full_budget() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: with a budget that cannot
        // run out, the verdict must not depend on the input order of
        // the fragments -- the counting is a sum over distinct parts,
        // so order can only change which boundary code surfaces, never
        // the verdict itself.
        let text = ["aaaaaaaaaa", "bcd", "zz"].concat();
        let forward = vec![
            (NodeId(0), "zz".to_string()),
            (NodeId(0), "bcd".to_string()),
            (NodeId(0), "aaaaaaaaaa".to_string()),
        ];
        let mut reverse = forward.clone();
        reverse.reverse();
        for fragments in [&forward, &reverse] {
            let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
            assert!(
                contains_chunked_fragments(&text, fragments, &budget)
                    .expect("budgeted chunk check"),
                "two counted matches must refuse regardless of input order"
            );
        }
        let one_match_forward = vec![(NodeId(0), "zz".to_string()), (NodeId(0), "qq".to_string())];
        let mut one_match_reverse = one_match_forward.clone();
        one_match_reverse.reverse();
        for fragments in [&one_match_forward, &one_match_reverse] {
            let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
            assert!(
                !contains_chunked_fragments(&text, fragments, &budget)
                    .expect("budgeted chunk check"),
                "one counted match must encode regardless of input order"
            );
        }
    }

    #[test]
    fn below_floor_fragment_charges_the_skip_in_contains_fragment() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1: the single-fragment
        // check skipped fragments below MIN_FRAGMENT_LEN (4 bytes)
        // with an uncharged `continue`, so each stored label iterated
        // the whole fragment list for free. The skipped iteration is
        // now charged `text.len().max(1)` before the `continue` --
        // the scan charge below already pays the iteration for
        // fragments that reach it, so only the skipped iteration is
        // charged here (one charge per iteration, never two).
        //
        // The row's missing test, verbatim: a 1-byte fragment with a
        // budget of 1 must refuse with Limit (fragment scan).
        let fragments = vec![(NodeId(0), "a".to_string())];
        let budget = std::cell::Cell::new(1);
        let error = contains_fragment("label", &fragments, &budget)
            .expect_err("one 1-byte fragment must exhaust a budget of 1");
        assert_fragment_scan_limit(error);
        // Exact arithmetic: one below-floor fragment costs
        // text.len() = 5 in EACH of the two passes (the
        // single-fragment loop, then the chunk rule it falls through
        // to), 10 total -- the established two-pass model, one charge
        // per iteration. A budget of 10 is spent exactly; 11 leaves 1.
        let budget = std::cell::Cell::new(10);
        assert!(
            !contains_fragment("label", &fragments, &budget).expect("budgeted fragment check"),
            "a label without a fragment still encodes"
        );
        assert_eq!(
            budget.get(),
            0,
            "one fragment must charge 5 in each of the two passes"
        );
        let budget = std::cell::Cell::new(11);
        assert!(
            !contains_fragment("label", &fragments, &budget).expect("budgeted fragment check"),
            "a label without a fragment still encodes"
        );
        assert_eq!(
            budget.get(),
            1,
            "one fragment must charge 5 in each of the two passes"
        );
        // An empty fragment is skipped the same way: it charges
        // text.len(), not 0, in each pass -- 10 total.
        let empty = vec![(NodeId(0), String::new())];
        let budget = std::cell::Cell::new(10);
        assert!(
            !contains_fragment("label", &empty, &budget).expect("budgeted fragment check"),
            "an empty fragment never vetoes"
        );
        assert_eq!(
            budget.get(),
            0,
            "an empty fragment must still charge 5 in each pass"
        );
        let budget = std::cell::Cell::new(1);
        let error = contains_fragment("label", &empty, &budget)
            .expect_err("one empty fragment must exhaust a budget of 1");
        assert_fragment_scan_limit(error);
        // The `.max(1)` floor: an empty text still charges 1, not 0,
        // in each pass -- 2 total.
        let budget = std::cell::Cell::new(2);
        assert!(
            !contains_fragment("", &fragments, &budget).expect("budgeted fragment check"),
            "an empty text holds no fragment"
        );
        assert_eq!(
            budget.get(),
            0,
            "an empty text must still charge 1 in each pass"
        );
        let budget = std::cell::Cell::new(1);
        let error = contains_fragment("", &fragments, &budget)
            .expect_err("one 1-byte fragment must exhaust a budget of 1 on an empty text");
        assert_fragment_scan_limit(error);
        let budget = std::cell::Cell::new(0);
        let error = contains_fragment("", &fragments, &budget)
            .expect_err("a zero budget must refuse before the skip");
        assert_fragment_scan_limit(error);
        // Scale control (no over-refusal): 100 one-byte fragments
        // against one 14-byte label charge 100 x 14 in each of the
        // two passes (single-fragment + chunk), 2800 total -- a
        // legitimate below-floor module still encodes.
        let many: Vec<(NodeId, String)> = (0..100)
            .map(|i| (NodeId(i as u32), "a".to_string()))
            .collect();
        let budget = std::cell::Cell::new(MAX_FRAGMENT_SCAN_BYTES);
        assert!(
            !contains_fragment("lbl-00000-qqqq", &many, &budget).expect("budgeted fragment check"),
            "one hundred 1-byte fragments must not veto a plain label"
        );
        assert_eq!(
            budget.get(),
            MAX_FRAGMENT_SCAN_BYTES - 2800,
            "100 skips x 14 bytes in each of the two passes"
        );
    }

    #[test]
    fn below_floor_fragment_charges_the_skip_in_chunked_check() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1: the chunk rule
        // skipped fragments below 2 bytes with an uncharged
        // `continue` before the scan charge -- the second free
        // iteration per label. The skipped iteration is now charged
        // `text.len().max(1)` before the `continue`.
        //
        // Pure skip: two 1-byte fragments against "label" (5 bytes)
        // charge 10; a budget of 10 is spent exactly, 9 refuses.
        let fragments = vec![(NodeId(0), "a".to_string()), (NodeId(0), "b".to_string())];
        let budget = std::cell::Cell::new(10);
        assert!(
            !contains_chunked_fragments("label", &fragments, &budget)
                .expect("budgeted chunk check"),
            "two 1-byte fragments never combine"
        );
        assert_eq!(
            budget.get(),
            0,
            "two skips must charge exactly 2 x text.len()"
        );
        let budget = std::cell::Cell::new(9);
        let error = contains_chunked_fragments("label", &fragments, &budget)
            .expect_err("two 1-byte fragments must exhaust a budget of 9");
        assert_fragment_scan_limit(error);
        // Mixed case (no double-count): text "xabx" (4 bytes),
        // fragments "a" (skipped, charges 4) and "ab" (scan 4 + 2,
        // grouping 1, counting 4 + 2) -- 17 total. A budget of 17 is
        // spent exactly; 16 refuses. If the skip charge were taken
        // unconditionally at the top of the loop, "ab" would cost an
        // extra 4 (21 total) and the budget-17 call would refuse, so
        // this pins the one-charge-per-iteration rule.
        let mixed = vec![(NodeId(0), "a".to_string()), (NodeId(0), "ab".to_string())];
        let budget = std::cell::Cell::new(17);
        assert!(
            !contains_chunked_fragments("xabx", &mixed, &budget).expect("budgeted chunk check"),
            "one counted match must encode"
        );
        assert_eq!(
            budget.get(),
            0,
            "skip 4 + scan 6 + grouping 1 + counting 6 must total 17"
        );
        let budget = std::cell::Cell::new(16);
        let error = contains_chunked_fragments("xabx", &mixed, &budget)
            .expect_err("the mixed shape must exhaust a budget of 16");
        assert_fragment_scan_limit(error);
    }

    #[test]
    fn heap_grouping_loop_charges_below_floor_fragments() {
        // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1: the heap
        // grouping loop's length filter (fragments below 3 bytes)
        // ran before its grouping charge, so below-floor fragments
        // were filtered out before any charge. Each skipped fragment
        // now charges 1 before the `continue` -- the same unit as
        // the grouping charge for a grouped fragment (there is no
        // text in scope here; the iteration is one length check).
        // Fragments "a" (skip 1), "ab" (skip 1), "abc" (group 1):
        // 3 total against an empty heap.
        let fragments = vec![
            (NodeId(0), "a".to_string()),
            (NodeId(0), "ab".to_string()),
            (NodeId(0), "abc".to_string()),
        ];
        let budget = std::cell::Cell::new(3);
        reject_chunked_fragments_across_heap(&[], &fragments, &budget)
            .expect("an empty heap holds no fragment");
        assert_eq!(
            budget.get(),
            0,
            "two skips plus one grouping charge must total 3 (budget was 3)"
        );
        let budget = std::cell::Cell::new(2);
        let error = reject_chunked_fragments_across_heap(&[], &fragments, &budget)
            .expect_err("three fragments must exhaust a budget of 2");
        assert_fragment_scan_limit(error);
    }
}
