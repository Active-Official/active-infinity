//! Hand-built wire image of a `Ref` chain, shared by the depth tests.
//!
//! The encoder refuses modules deeper than `Limits::default().max_depth`
//! (INF-09), so a test that needs a *wire image* deeper than the ceiling
//! cannot build it with `encode()` — it must hand-roll the bytes. The
//! layout mirrors `tests/working_budget_tests.rs` (INF-06: `HEADER_SIZE`
//! 224, section order `Section::ALL`, node records 32 bytes, Blake3
//! content hash over the image with the hash field zeroed).
//!
//! Shape: node 0 is `Int(0)` (kind 2, `a` = value); node `i >= 1` is
//! `Ref(i - 1)` (kind 11, `a` = target); the edge table is exactly the
//! derived set `(child, referencer)` — `Ref(i)` contributes `(i - 1, i)`;
//! the root is the last node. Depth equals the node count: the root is
//! depth 1, the leaf `Int` depth `node_count`. All other sections are
//! empty. Test files include this one with
//! `#[path = "deep_chain_image.rs"] mod deep_chain_image;`.
//!
//! The file is shared across test targets (INF-09, INF-L13, R2-INF-CANON-01),
//! each using a different subset of the builders, so unused builders are
//! expected in any one target and are not dead code in the usual sense.
#![allow(dead_code)]

use active_infinity::hash_image;
use active_infinity::layout::{DIALECT_HASH_GOLDEN, FLAG_ANNOTATIONS, FORMAT_MINOR, HEADER_SIZE};

fn align8(value: usize) -> usize {
    value.saturating_add(7) & !7
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Build a wire image whose module is a `Ref` chain of `depth` nodes
/// (depth == node count), root the last node, no other sections.
///
/// `depth` must be at least 1 (a lone `Int` leaf). The image is
/// structurally valid for any depth the caller's limits allow: the
/// content hash is stamped, the edge table is exactly the derived set,
/// and every node is reachable from the root.
pub fn build_ref_chain_image(depth: u32) -> Vec<u8> {
    assert!(depth >= 1, "a chain needs at least the leaf node");
    let count = depth as usize;

    // Nodes: 32 bytes each — kind, 3 flag bytes (0), aux u32, a/b/c u64.
    // `Int(0)`: kind 2, a = 0. `Ref(target)`: kind 11, a = target.
    let mut nodes = Vec::with_capacity(count * 32);
    nodes.push(2u8);
    nodes.extend_from_slice(&[0u8; 3]);
    push_u32(&mut nodes, 0);
    push_u64(&mut nodes, 0);
    push_u64(&mut nodes, 0);
    push_u64(&mut nodes, 0);
    for target in 0..count - 1 {
        nodes.push(11u8);
        nodes.extend_from_slice(&[0u8; 3]);
        push_u32(&mut nodes, 0);
        push_u64(&mut nodes, target as u64);
        push_u64(&mut nodes, 0);
        push_u64(&mut nodes, 0);
    }

    // Edges: exactly the derived set, strictly increasing. A stored row is
    // (child, referencer) — `check_edges` derives `(child, index)` per
    // node — so `Ref(i)` over child `i - 1` contributes `(i - 1, i)`.
    let mut edges = Vec::with_capacity((count - 1) * 8);
    for referencer in 1..count {
        push_u32(&mut edges, (referencer - 1) as u32);
        push_u32(&mut edges, referencer as u32);
    }

    // Bindings: one root word, then zero name/node pairs.
    let mut bindings = Vec::with_capacity(8);
    push_u32(&mut bindings, (count - 1) as u32);
    push_u32(&mut bindings, 0);

    // Section bodies in `Section::ALL` order; everything else is empty.
    let empty: Vec<u8> = Vec::new();
    let bodies: [&[u8]; 17] = [
        &nodes, &empty, // children
        &empty, // fields
        &empty, // parts
        &edges, &empty, // strings
        &empty, // blobs
        &empty, // annotations
        &empty, // provenance
        &empty, // extensions
        &empty, // units
        &empty, // types
        &empty, // aux
        &empty, // numbers
        &empty, // secrets
        &empty, // hashes
        &bindings,
    ];
    let counts: [u32; 17] = [
        depth,
        0,
        0,
        0,
        (count - 1) as u32,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
    ];
    assemble(&bodies, &counts)
}

/// Lay section bodies out after the header and stamp the content hash.
/// Verbatim the `working_budget_tests.rs` (INF-06) assembler.
fn assemble(bodies: &[&[u8]; 17], counts: &[u32; 17]) -> Vec<u8> {
    assemble_with_flags(bodies, counts, 0)
}

/// The same assembler with explicit header flags: an image carrying
/// annotations must set `FLAG_ANNOTATIONS`, or the validator refuses it
/// with `infinity/annotation` for "annotations present without the
/// flag" before any annotation check runs. The flag is part of the
/// hashed header, so it is set before the content hash is stamped.
/// `FLAG_CANONICAL` is deliberately NOT set: these images are
/// hand-built in arena order, not canonical order, so a default decode
/// would refuse them as not-canonical -- which is fine, because the
/// tests that use them assert the refusal that runs before the proof.
fn assemble_with_flags(bodies: &[&[u8]; 17], counts: &[u32; 17], flags: u16) -> Vec<u8> {
    let mut image = vec![0u8; HEADER_SIZE];
    image[0..4].copy_from_slice(b"AINF");
    image[4..6].copy_from_slice(&1u16.to_le_bytes());
    image[6..8].copy_from_slice(&FORMAT_MINOR.to_le_bytes());
    image[8..10].copy_from_slice(&flags.to_le_bytes());
    image[10..12].copy_from_slice(&(HEADER_SIZE as u16).to_le_bytes());
    // [12..16] reserved zero; [16..48] content hash, patched below.
    image[48..56].copy_from_slice(&DIALECT_HASH_GOLDEN.to_le_bytes());
    let mut cursor = HEADER_SIZE;
    let mut offsets = [0u32; 17];
    for (index, body) in bodies.iter().enumerate() {
        cursor = align8(cursor);
        offsets[index] = cursor as u32;
        image.extend_from_slice(body);
        // Zero padding to the next 8-byte boundary.
        while image.len() % 8 != 0 {
            image.push(0);
        }
        cursor = image.len();
    }
    let total_size = image.len() as u64;
    image[56..64].copy_from_slice(&total_size.to_le_bytes());
    for (index, span) in offsets.iter().enumerate() {
        let base = 64 + index * 8;
        image[base..base + 4].copy_from_slice(&span.to_le_bytes());
        image[base + 4..base + 8].copy_from_slice(&counts[index].to_le_bytes());
    }
    // The hash covers the whole image with the hash field zeroed.
    let hash = hash_image(&image).expect("hash a well-formed image");
    image[16..48].copy_from_slice(&hash);
    image
}

// ---------------------------------------------------------------------------
// Annotation fixtures (rework 8 findings #2/#3/#6).
//
// The encoder refuses modules whose annotation graph is cyclic or whose
// annotation-edge chain is longer than the 128-edge cap, so a test that
// needs a *wire image* of such a shape cannot build it with `encode()`
// -- it must hand-roll the bytes, exactly as `build_ref_chain_image`
// does for deep content chains. All fixtures below share the same
// conventions: one empty source string (string id 0), annotations
// sorted strictly by (node, kind, a, b) as `check_annotations` demands,
// the stored edge table exactly the derived set, every node reachable
// from the module root or an annotation subject/expression, and the
// `FLAG_ANNOTATIONS` header flag set. The images are structurally valid
// up to the check that must refuse them (`check_acyclic` for the cyclic
// ones, `check_annotation_depth` for the deep ones), which runs before
// the canonical proof -- so their non-canonical node order never
// matters to the asserted refusal.
// ---------------------------------------------------------------------------

/// One node record: kind byte, 3 flag bytes (0), aux u32, a/b/c u64.
fn push_node(out: &mut Vec<u8>, kind: u8, a: u64, b: u64, c: u64) {
    out.push(kind);
    out.extend_from_slice(&[0u8; 3]);
    push_u32(out, 0);
    push_u64(out, a);
    push_u64(out, b);
    push_u64(out, c);
}

/// One annotation record: (subject node, kind, a, b) -- 16 bytes.
/// Constraint (kind 1): a = source string id, b = expression node.
/// Intent (kind 0): a = text string id, b = 0.
fn push_annotation(out: &mut Vec<u8>, node: u32, kind: u32, a: u32, b: u32) {
    push_u32(out, node);
    push_u32(out, kind);
    push_u32(out, a);
    push_u32(out, b);
}

/// Strings section body for a list of strings: (count+1) offset table,
/// then the heap bytes.
fn strings_body(strings: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = 0u32;
    for s in strings {
        push_u32(&mut out, offset);
        offset += s.len() as u32;
    }
    push_u32(&mut out, offset);
    for s in strings {
        out.extend_from_slice(s.as_bytes());
    }
    out
}

/// Bindings body for a root-only module: the root word, then zero pairs.
fn root_bindings(root: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    push_u32(&mut out, root);
    push_u32(&mut out, 0);
    out
}

/// Build a wire image of a PURE annotation-expression chain with
/// `expr_count` expression nodes: `expr_count` annotation edges in
/// total (the subject's edge plus one per expression link).
///
/// Nodes: exprs `E_0..E_{m-1}` are `Int(i)` (ids `0..m-1`); node `m` is
/// `Int(0)` (the subject's child); node `m+1` is `Array[m]` (the one
/// subject). Annotations, sorted by subject node: `(E_i, Constraint,
/// "", E_{i+1})` for `i in 0..m-2`, then `(subject, Constraint, "",
/// E_0)`. The weighted annotation depth of the last expression is
/// `expr_count`: 129 refuses, 200 refuses, 128 is the allowed cap.
///
/// `expr_count` must be at least 2 (one expression link plus the
/// subject's edge).
pub fn build_pure_chain_image(expr_count: u32) -> Vec<u8> {
    assert!(
        expr_count >= 2,
        "a pure chain needs at least two expression nodes"
    );
    let m = expr_count as usize;
    let child = m as u32;
    let subject = (m + 1) as u32;
    let mut nodes = Vec::with_capacity((m + 2) * 32);
    for i in 0..m {
        push_node(&mut nodes, 2, i as u64, 0, 0);
    }
    push_node(&mut nodes, 2, 0, 0, 0);
    push_node(&mut nodes, 7, 0, 1, 0);
    let mut children = Vec::with_capacity(4);
    push_u32(&mut children, child);
    let mut edges = Vec::with_capacity(8);
    push_u32(&mut edges, child);
    push_u32(&mut edges, subject);
    let strings = strings_body(&[""]);
    let mut annotations = Vec::with_capacity(m * 16);
    for i in 0..m - 1 {
        push_annotation(&mut annotations, i as u32, 1, 0, (i + 1) as u32);
    }
    push_annotation(&mut annotations, subject, 1, 0, 0);
    let bindings = root_bindings(0);
    let empty: Vec<u8> = Vec::new();
    let bodies: [&[u8]; 17] = [
        &nodes,
        &children,
        &empty,
        &empty,
        &edges,
        &strings,
        &empty,
        &annotations,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &bindings,
    ];
    let counts: [u32; 17] = [
        (m + 2) as u32,
        1,
        0,
        0,
        1,
        1,
        0,
        m as u32,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
    ];
    assemble_with_flags(&bodies, &counts, FLAG_ANNOTATIONS)
}

/// Build a wire image of the INTERLEAVED annotation-expression chain
/// (rework 8 finding #1/#3): two identical subjects `Array[Int(0)]`
/// each annotated `Constraint{expr:E_0}`, and levels `E_i = Array[C_i]`
/// with `C_i` annotated `Constraint{expr:E_{i+1}}` -- every constraint
/// hangs on a *child* of a compound expression, so a content edge sits
/// between every two annotation edges.
///
/// Node ids: 0 is `Int(0)` (the module root and the subjects' shared
/// child); 1 and 2 are the subjects (`Array[0]`); `E_i` is `3 + 2i`
/// (`Array[C_i]`, children offset `2 + i`); `C_i` is `4 + 2i`
/// (`Int(i)`). Annotations, sorted by subject node: the two subject
/// edges, then `(C_i, Constraint, "", E_{i+1})` for `i in 0..levels-2`.
/// The weighted annotation depth of the last level is `levels`: 128 is
/// the allowed cap, 129 refuses.
///
/// `levels` must be at least 2 (one chain link plus the subject edges).
pub fn build_interleaved_chain_image(levels: u32) -> Vec<u8> {
    assert!(
        levels >= 2,
        "an interleaved chain needs at least two levels"
    );
    let k = levels as usize;
    let e = |i: usize| (3 + 2 * i) as u32;
    let c = |i: usize| (4 + 2 * i) as u32;
    let mut nodes = Vec::with_capacity((3 + 2 * k) * 32);
    push_node(&mut nodes, 2, 0, 0, 0);
    push_node(&mut nodes, 7, 0, 1, 0);
    push_node(&mut nodes, 7, 1, 1, 0);
    for i in 0..k {
        push_node(&mut nodes, 7, (2 + i) as u64, 1, 0);
        push_node(&mut nodes, 2, i as u64, 0, 0);
    }
    let mut children = Vec::with_capacity((2 + k) * 4);
    push_u32(&mut children, 0);
    push_u32(&mut children, 0);
    for i in 0..k {
        push_u32(&mut children, c(i));
    }
    let mut edges = Vec::with_capacity((2 + k) * 8);
    push_u32(&mut edges, 0);
    push_u32(&mut edges, 1);
    push_u32(&mut edges, 0);
    push_u32(&mut edges, 2);
    for i in 0..k {
        push_u32(&mut edges, c(i));
        push_u32(&mut edges, e(i));
    }
    let strings = strings_body(&[""]);
    let mut annotations = Vec::with_capacity((k + 1) * 16);
    push_annotation(&mut annotations, 1, 1, 0, e(0));
    push_annotation(&mut annotations, 2, 1, 0, e(0));
    for i in 0..k - 1 {
        push_annotation(&mut annotations, c(i), 1, 0, e(i + 1));
    }
    let bindings = root_bindings(0);
    let empty: Vec<u8> = Vec::new();
    let bodies: [&[u8]; 17] = [
        &nodes,
        &children,
        &empty,
        &empty,
        &edges,
        &strings,
        &empty,
        &annotations,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &bindings,
    ];
    let counts: [u32; 17] = [
        (3 + 2 * k) as u32,
        (2 + k) as u32,
        0,
        0,
        (2 + k) as u32,
        1,
        0,
        (k + 1) as u32,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
    ];
    assemble_with_flags(&bodies, &counts, FLAG_ANNOTATIONS)
}

/// Build a wire image of the p14 self-expression cycle: node 0 is
/// `Int(0)` (the module root and the subject's child); node 1 is
/// `Array[0]` annotated `Constraint{expr: 1}` -- an edge back onto
/// itself, so the combined graph is cyclic and `check_acyclic` refuses
/// the image with `infinity/cycle`.
pub fn build_self_expr_cycle_image() -> Vec<u8> {
    let mut nodes = Vec::with_capacity(2 * 32);
    push_node(&mut nodes, 2, 0, 0, 0);
    push_node(&mut nodes, 7, 0, 1, 0);
    let mut children = Vec::with_capacity(4);
    push_u32(&mut children, 0);
    let mut edges = Vec::with_capacity(8);
    push_u32(&mut edges, 0);
    push_u32(&mut edges, 1);
    let strings = strings_body(&[""]);
    let mut annotations = Vec::with_capacity(16);
    push_annotation(&mut annotations, 1, 1, 0, 1);
    let bindings = root_bindings(0);
    let empty: Vec<u8> = Vec::new();
    let bodies: [&[u8]; 17] = [
        &nodes,
        &children,
        &empty,
        &empty,
        &edges,
        &strings,
        &empty,
        &annotations,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &bindings,
    ];
    let counts: [u32; 17] = [2, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assemble_with_flags(&bodies, &counts, FLAG_ANNOTATIONS)
}

/// Build a wire image of the p14 mutual-expression cycle: node 0 is
/// `Int(0)` (the module root); nodes 1 and 2 are `Int(1)`/`Int(2)`
/// annotated `Constraint{expr: 2}` and `Constraint{expr: 1}`; node 3 is
/// `Int(0)` (the subject's child); node 4 is `Array[3]` annotated
/// `Intent("")`. The `1 <-> 2` annotation cycle makes the combined
/// graph cyclic, so `check_acyclic` refuses the image with
/// `infinity/cycle`.
pub fn build_mutual_expr_cycle_image() -> Vec<u8> {
    let mut nodes = Vec::with_capacity(5 * 32);
    push_node(&mut nodes, 2, 0, 0, 0);
    push_node(&mut nodes, 2, 1, 0, 0);
    push_node(&mut nodes, 2, 2, 0, 0);
    push_node(&mut nodes, 2, 0, 0, 0);
    push_node(&mut nodes, 7, 0, 1, 0);
    let mut children = Vec::with_capacity(4);
    push_u32(&mut children, 3);
    let mut edges = Vec::with_capacity(8);
    push_u32(&mut edges, 3);
    push_u32(&mut edges, 4);
    let strings = strings_body(&[""]);
    let mut annotations = Vec::with_capacity(3 * 16);
    push_annotation(&mut annotations, 1, 1, 0, 2);
    push_annotation(&mut annotations, 2, 1, 0, 1);
    push_annotation(&mut annotations, 4, 0, 0, 0);
    let bindings = root_bindings(0);
    let empty: Vec<u8> = Vec::new();
    let bodies: [&[u8]; 17] = [
        &nodes,
        &children,
        &empty,
        &empty,
        &edges,
        &strings,
        &empty,
        &annotations,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &bindings,
    ];
    let counts: [u32; 17] = [5, 1, 0, 0, 1, 1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assemble_with_flags(&bodies, &counts, FLAG_ANNOTATIONS)
}

/// Build a wire image of the INTERLEAVED content+annotation cycle
/// (rework 10 finding #6): node 0 is `Int(0)` (the module root and
/// the subject's child); node 1 is `Array[0]` (S) annotated
/// `Constraint{expr: 2}`; node 2 is `Array[1]` (E = Array[S]) -- the
/// content edge 2 -> 1 closes the cycle 1 ->(annotation) 2
/// ->(content) 1, so `check_acyclic` refuses the image with
/// `infinity/cycle`.
pub fn build_interleaved_cycle_image() -> Vec<u8> {
    let mut nodes = Vec::with_capacity(3 * 32);
    push_node(&mut nodes, 2, 0, 0, 0);
    push_node(&mut nodes, 7, 0, 1, 0);
    push_node(&mut nodes, 7, 1, 1, 0);
    let mut children = Vec::with_capacity(8);
    push_u32(&mut children, 0);
    push_u32(&mut children, 1);
    let mut edges = Vec::with_capacity(16);
    push_u32(&mut edges, 0);
    push_u32(&mut edges, 1);
    push_u32(&mut edges, 1);
    push_u32(&mut edges, 2);
    let strings = strings_body(&[""]);
    let mut annotations = Vec::with_capacity(16);
    push_annotation(&mut annotations, 1, 1, 0, 2);
    let bindings = root_bindings(0);
    let empty: Vec<u8> = Vec::new();
    let bodies: [&[u8]; 17] = [
        &nodes,
        &children,
        &empty,
        &empty,
        &edges,
        &strings,
        &empty,
        &annotations,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &empty,
        &bindings,
    ];
    let counts: [u32; 17] = [3, 2, 0, 0, 2, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assemble_with_flags(&bodies, &counts, FLAG_ANNOTATIONS)
}
