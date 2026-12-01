//! A three-way, field-level merge of module roots.
//!
//! Two parties start from a shared `base` module and each produces a `left` and
//! a `right` module. The merge compares the root tables field by field, and
//! when both sides changed the same table field it compares that table's
//! fields in turn, recursing until a field that actually disagrees is found
//! (INF-MERGE-01): two sides editing disjoint leaves of the same nested
//! table merge cleanly, and only a leaf both sides changed differently
//! conflicts. Subtrees are compared by the canonical encoding of the
//! subtree alone, so a field that merely moved inside a module still compares
//! equal.
//!
//! Two things never merge automatically, because a "clean" answer would be a
//! lie or an oracle:
//!
//! - **Annotations** are not combined field by field. If the two sides carry
//!   different annotations, the merge reports `<annotations>` rather than
//!   guessing which intent, constraint or immutability flag survives. (An
//!   annotation has no name to merge by, and two sides that each replaced the
//!   same annotation would otherwise end up with both.) The comparison is
//!   base-aware like bindings, provenance and extensions: a component
//!   changed on one side only is taken, and only a component changed
//!   differently on both sides conflicts (R2-INF-MRG-09). A container
//!   subject is identified by its field path from the root, not by the
//!   canonical image of its subtree, so an edit inside an annotated
//!   container no longer renames its subject; a leaf subject still keys
//!   by its image, and a secret-bearing subject still keys `"SECRET"`.
//! - **Secret material** is never compared. A field whose subtree reaches a
//!   secret conflicts even when both sides are byte-identical, so the outcome
//!   says nothing about whether two secrets match (`SECURITY.md` I-2). The
//!   one exception is a deletion: a field one side deleted and the other
//!   kept unchanged from base merges cleanly as a deletion (INF-MERGE-07),
//!   because deleting removes the secret instead of comparing or preserving
//!   it, and "unchanged" is judged by structure with secrets by presence
//!   only, never by secret bytes.
//!
//! Bindings, provenance, extensions and annotations are base-aware: a
//! component changed on one side only is taken, and a component changed
//! differently on both sides is
//! a conflict. When a `TakeRight` decision replaces a subtree, annotations
//! and bindings naming nodes inside the replaced subtree follow the import:
//! each replaced node is repointed at the node in the same structural
//! position in the imported copy (INF-MERGE-03, NF-MERGE01-01). A node with
//! no counterpart there — the right side renamed or restructured it —
//! loses its annotation or binding instead of ghosting the stale value
//! back into the module, and a node that still survives through another
//! field keeps its original annotation or binding.
//!
//! When a side deletes a field the other side kept unchanged -- or both
//! sides delete it -- the deletion stands, but the deleted cone's nodes
//! stay in the left arena, and an annotation or binding naming one of
//! them would ghost the value back into the module (R2-INF-MRG-01). The
//! merge therefore collects the left cone of every field the left side
//! deleted, by matching the field's base cone against the nodes the left
//! root no longer reaches: a candidate matches only when its whole cone
//! is canonically structurally equal to the base cone -- secrets by
//! presence only, never by value alone. There is deliberately no
//! binding-based exclusion of candidates (round-2 rework of R2-INF-MRG-01):
//! a left binding retargeted onto a deleted cone names the same component
//! by name, so name equality cannot prove a candidate is some other node,
//! and structural target equality cannot prove identity for same-valued
//! retargets. When more identical orphaned
//! cones exist than deleted fields account for, and metadata names one
//! of them, the merge reports `<annotations>` / `<bindings>` instead of
//! guessing which cone was deleted. A sole orphaned candidate is
//! collected only when no all-sides-unchanged metadata proves it is some
//! other node (round-3 rework of the R2 review's Medium Alert 1): a
//! binding or annotation naming a base node outside the union of every
//! deleted cone of the group, surviving only through metadata, preserves
//! its candidate instead of collecting it. A node that still survives through
//! another field keeps its annotation or binding (the live-guard in
//! `reconcile_metadata`). Free text in metadata is compared **redacted** (secret literals
//! are replaced by the marker first), so a metadata comparison cannot be used
//! to guess a secret. A binary extension payload is hashed over its redacted
//! bytes (INF-MERGE-02), so the same rule holds where there is no text to
//! redact. The provenance, extensions and annotations comparisons share
//! one cumulative redaction budget (`MAX_MERGE_WORK`): each section writes
//! its spent remainder back, so the three together spend at most one
//! budget, not one each (INF-MERGE-05).
//!
//! Work is bounded by a node budget: every subtree comparison materialises only
//! the reachable cone of that subtree (never the whole module), imported
//! right-hand nodes are charged against [`MAX_MERGE_NODES`], and a total visit
//! budget [`MAX_MERGE_WORK`] stops a pathological conflict walk. Secret
//! walks are memoized per (module, node) within one merge, so the three
//! comparisons of one field share the walks (INF-MERGE-06). When the
//! budget cannot pay for another level of conflict refinement, the
//! refinement stops and the parent conflict stands instead of erroring:
//! a large legitimate conflicting merge reports its conflicts rather
//! than failing with `Limit("merge work")` (INF-MERGE-06). The output
//! ceiling is checked on the kept-node count before the final encode
//! (INF-MERGE-04), so an over-ceiling merge is refused without paying for a
//! canonical encode + decode of a module that is thrown away.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::ir::{Annotation, AnnotationKind, InfinityModule, Inode, NodeId, Provenance};
use crate::layout::EncodeOpts;
use crate::{decode, encode, encode_with, Error, Result};

/// Largest module this merge accepts, in nodes, and the most right-hand nodes
/// it will import in total.
///
/// Each subtree comparison encodes a subtree, so the work is proportional to
/// the reachable node count. The ceiling keeps one hostile or accidental input
/// from turning a local merge into an unbounded job; it is far above any module
/// an agent edits by hand.
pub const MAX_MERGE_NODES: usize = 262_144;

/// Total node visits one merge may spend on substring materialisation and
/// secret walks. Three comparisons per disjoint field stay well below this;
/// a pathological nested conflict walk hits it and fails closed.
pub const MAX_MERGE_WORK: usize = 16 * MAX_MERGE_NODES;

/// References (table fields, array elements, children) a merge compares.
///
/// A node can hold far more references than [`MAX_MERGE_NODES`] counts nodes,
/// and merge builds per-input maps keyed by field name, so a two-node table
/// with millions of fields would cost memory proportional to its width while
/// the node budget saw nothing. This ceiling is checked before a map or a
/// traversal is built.
pub const MAX_MERGE_EDGES: usize = 4 * MAX_MERGE_NODES;

/// Canonical subtree bytes a merge encodes while comparing, plus the
/// extension payload bytes it hashes while comparing (R2-INF-MRG-07).
///
/// Equality compares re-encoded fragments, and a small node set can share one
/// large value across thousands of fields, so a node budget alone would let
/// the work amplify to gigabytes. This budget bounds the encoding itself —
/// and the extension hashing, which `extensions_key` charges here per
/// payload byte, so comparison work stays visible to the budget that
/// bounds it.
pub const MAX_MERGE_BYTES: usize = 256 << 20;

/// Total bytes of conflict paths one merge may report.
pub const MAX_CONFLICT_PATH_BYTES: usize = 1 << 20;

/// Deepest nested conflict path reported.
const MAX_CONFLICT_DEPTH: usize = 64;

/// Work charges one level of conflict refinement costs, per node of
/// the refined cone (INF-MERGE-06). Deciding one child costs up to
/// three fresh secret walks at two charges per node plus six subtree
/// images at one charge per node; one level's children partition the
/// parent's cone, so a level costs `12 x cone`.
const REFINEMENT_LEVEL_CHARGES_PER_NODE: usize = 12;

/// Why a field could not be merged automatically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    /// Both sides added the field with different values.
    AddAdd,
    /// Both sides changed the field to different values.
    ModifyModify,
    /// One side deleted the field while the other changed it.
    DeleteModify,
    /// The roots are not tables of the same shape. The merge never descends into
    /// a non-table field to classify a mismatch: a nested shape change is
    /// `ModifyModify`.
    KindMismatch,
}

/// One conflicting field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// Path from the module root (`"server.port"`); `""` names the root itself.
    ///
    /// A field name is escaped so the path is unambiguous: `\` becomes `\\`,
    /// `.` becomes `\.`, and a leading `<` becomes `\<` (the `<bindings>`,
    /// `<annotations>`, `<provenance>` and `<extensions>` markers belong to the
    /// merge, not to a field). Unescape by reversing those three rules.
    pub field: String,
    /// Why the merge refused to choose.
    pub kind: ConflictKind,
}

/// The result of a merge.
#[derive(Debug, Clone, PartialEq)]
pub enum Merge {
    /// Every field merged; the module is canonical and validated.
    Clean(Box<InfinityModule>),
    /// At least one field conflicts; no module is produced.
    Conflicts(Vec<Conflict>),
}

impl Merge {
    /// Share the merged module, when the merge was clean.
    pub fn module(&self) -> Option<&InfinityModule> {
        match self {
            Merge::Clean(module) => Some(module),
            Merge::Conflicts(_) => None,
        }
    }

    /// Take the merged module, when the merge was clean.
    pub fn into_module(self) -> Option<InfinityModule> {
        match self {
            Merge::Clean(module) => Some(*module),
            Merge::Conflicts(_) => None,
        }
    }

    /// The conflicts, when the merge had any.
    pub fn conflicts(&self) -> &[Conflict] {
        match self {
            Merge::Clean(_) => &[],
            Merge::Conflicts(conflicts) => conflicts,
        }
    }
}

/// Merge `left` and `right` against their common `base`.
pub fn merge(
    base: &InfinityModule,
    left: &InfinityModule,
    right: &InfinityModule,
) -> Result<Merge> {
    // Reject dangling references, cycles, excessive depth and oversized
    // modules before any canonical work: every later walk assumes a graph.
    let max_depth = crate::layout::Limits::default().max_depth;
    for module in [base, left, right] {
        if module.node_count() > MAX_MERGE_NODES {
            return Err(Error::Limit {
                kind: "merge node count",
                limit: MAX_MERGE_NODES as u64,
            });
        }
        module.validate_structure(MAX_MERGE_NODES as u64, max_depth)?;
    }
    // Every secret anywhere in the three inputs, so a hash that copies one is
    // never compared by value even when the copy lives in another input.
    let mut hash_secrets: Vec<Vec<u8>> = Vec::new();
    for module in [base, left, right] {
        hash_secrets.extend(crate::interop::secret_bytes(module));
    }
    // A conflict path is an export: a field name that copies a secret literal
    // would publish it in the report, exactly like an annotation or a binding
    // name. One union of the three inputs' text forms covers a copy that lives
    // in a different input (cross-cutting pass 1, #5).
    let mut secret_texts: Vec<String> = Vec::new();
    for module in [base, left, right] {
        secret_texts.extend(crate::interop::secret_texts(module));
    }
    secret_texts.sort();
    secret_texts.dedup();
    let ctx = Ctx {
        base,
        left,
        right,
        budget: Cell::new(MAX_MERGE_WORK),
        bytes: Cell::new(MAX_MERGE_BYTES),
        hash_secrets,
        secret_texts,
        redaction: Cell::new(MAX_MERGE_WORK),
        secret_memo: RefCell::new(HashMap::new()),
    };

    let mut conflicts = ConflictSet::default();
    let plan = ctx.metadata_plan(&mut conflicts)?;

    let Some(base_fields) = root_fields(base) else {
        conflicts.push(String::new(), ConflictKind::KindMismatch)?;
        return Ok(Merge::Conflicts(conflicts.into_vec()));
    };
    let Some(left_fields) = root_fields(left) else {
        conflicts.push(String::new(), ConflictKind::KindMismatch)?;
        return Ok(Merge::Conflicts(conflicts.into_vec()));
    };
    let Some(right_fields) = root_fields(right) else {
        conflicts.push(String::new(), ConflictKind::KindMismatch)?;
        return Ok(Merge::Conflicts(conflicts.into_vec()));
    };
    let base_map = field_map(base_fields)?;
    let left_map = field_map(left_fields)?;
    let right_map = field_map(right_fields)?;

    let names: BTreeSet<&str> = base_map
        .keys()
        .chain(left_map.keys())
        .chain(right_map.keys())
        .copied()
        .collect();

    let mut decisions: BTreeMap<String, Decision> = BTreeMap::new();
    for name in names {
        let b = base_map.get(name).copied();
        let l = left_map.get(name).copied();
        let r = right_map.get(name).copied();
        match ctx.decide(b, l, r, 0)? {
            Decision::Conflict(kind) => {
                // Describe the conflict as precisely as the shapes allow: both
                // sides being tables means the disagreement is inside them, and
                // a dotted path names the field that actually differs. When
                // the refinement is truncated (INF-MERGE-06) the parent
                // path stands for the unrefined remainder as well: the
                // report then holds the conflicts established so far plus
                // the parent, never an error for a conflict the merge
                // already established.
                let before = conflicts.len();
                // R2-INF-MRG-04: escape the first path segment. The
                // refinement appends deeper segments through
                // `field_label`, but the initial path was the raw field
                // name, so a literal `"a.b"` field reported `"a.b.x"`
                // and two distinct conflicts could report the identical
                // path. A `Limit` from redaction keeps the historical
                // raw name: the escaped label is uncomputable in that
                // corner, and skipping the refinement would drop deeper
                // conflicts the current code still reports (a shorter
                // child name can fit the remaining budget where the
                // longer parent name does not -- `redact_within` fails
                // iff `cost > remaining`, `redaction_cost` scales with
                // name length). Round 2: the label computed below is
                // REUSED for the parent push instead of calling
                // `field_label(name)` a second time -- the second call
                // charged the same redaction twice, and near the budget
                // boundary it failed with `Limit`, which the fallback
                // swallowed, silently dropping a real conflict into a
                // `Clean` merge. Only the `Limit` arm keeps the
                // historical second call (it fails the same way and is
                // swallowed); any other error still propagates.
                let (initial_path, initial_label_ok) = match ctx.field_label(name) {
                    Ok(label) => (label, true),
                    Err(Error::Limit { .. }) => (name.to_string(), false),
                    Err(error) => return Err(error),
                };
                let complete = match ctx.nested_conflicts(&initial_path, b, l, r, 0, &mut conflicts)
                {
                    Ok(complete) => complete,
                    Err(Error::Limit { .. }) => false,
                    Err(error) => return Err(error),
                };
                if !complete || conflicts.len() == before {
                    // INF-MERGE-06: the parent path stands for the
                    // unrefined remainder. If even the parent no longer
                    // fits the conflict-path budget (or its label cannot
                    // be redacted within budget), the established
                    // conflicts stand alone — erroring here would
                    // discard a real conflict report for a merge whose
                    // conflicts are already established.
                    // R2-INF-MRG-04 (round 2): reuse the label computed
                    // above instead of calling `field_label(name)` a
                    // second time. The second call charged the same
                    // redaction twice; near the budget boundary it
                    // failed with `Limit` and was swallowed, so the
                    // parent -- and with it the whole conflict -- was
                    // silently dropped. Only when the initial call
                    // itself returned `Limit` (raw-name arm) does the
                    // fallback keep its historical second call, which
                    // fails the same way and is swallowed.
                    if initial_label_ok {
                        match conflicts.push(initial_path, kind) {
                            Ok(()) => {}
                            Err(Error::Limit { .. }) => {}
                            Err(error) => return Err(error),
                        }
                    } else {
                        match ctx.field_label(name) {
                            Ok(label) => match conflicts.push(label, kind) {
                                Ok(()) => {}
                                Err(Error::Limit { .. }) => {}
                                Err(error) => return Err(error),
                            },
                            Err(Error::Limit { .. }) => {}
                            Err(error) => return Err(error),
                        }
                    }
                }
            }
            decision => {
                decisions.insert(name.to_string(), decision);
            }
        }
    }
    // Fields the left side deleted (R2-INF-MRG-01): a `KeepLeft` on a
    // field the left side deleted while the right side kept it unchanged
    // carries no `Delete` decision and no left cone reference, and a
    // both-sides delete has a `Delete` but no left field to collect from
    // either -- so the scan below finds the left cones by matching each
    // deleted field's base cone against the nodes the left root no longer
    // reaches. An ambiguity it cannot resolve soundly joins the conflicts
    // here, before the early return below.
    let left_deleted_roots = ctx.scan_deleted_left_cones(&mut conflicts)?;

    if !conflicts.is_empty() {
        conflicts.sort();
        return Ok(Merge::Conflicts(conflicts.into_vec()));
    }

    let mut merged = left.clone();
    // Counts only nodes a take actually appends (R2-INF-MRG-06): a
    // second take of an already-imported shared cone appends 0, so
    // the budget charges new nodes, not takes.
    let mut imported = 0usize;
    // Filled by the apply steps below and consumed by
    // `reconcile_metadata` before the final encode.
    let mut state = RemapState {
        // One right-NodeId -> merged-NodeId map for the whole merge
        // (R2-INF-MRG-06): sized here, shared by every
        // `import_subtree` call below, so a shared cone is
        // imported once.
        shared_imports: vec![NodeId::NONE; right.node_count()],
        ..Default::default()
    };
    let mut additions: Vec<(String, NodeId)> = Vec::new();
    if let Some(root) = merged.root() {
        // Copy right-hand subtrees before mutating the root table, so the
        // fragment import never sees a borrowed root.
        for (name, decision) in &decisions {
            if let Decision::TakeRight(id) = decision {
                let (copied, nodes) =
                    import_subtree(&mut merged, right, *id, &mut state.shared_imports)?;
                imported = imported.saturating_add(nodes);
                if imported > MAX_MERGE_NODES {
                    return Err(Error::Limit {
                        kind: "merge imported nodes",
                        limit: MAX_MERGE_NODES as u64,
                    });
                }
                additions.push((name.clone(), copied));
                // A TakeRight replaces the left subtree this field held:
                // annotations and bindings naming its nodes must follow
                // the import (INF-MERGE-03, NF-MERGE01-01). The walk
                // reads the left cone from `merged`, which still holds
                // the left nodes under their left ids — imports only
                // append nodes, so nothing here has moved yet. A field
                // the left side never had (added on the right, or added
                // on both sides) has no left cone to walk.
                if let Some(left_id) = left_map.get(name.as_str()).copied() {
                    ctx.remap_cone(&merged, right, left_id, *id, copied, &mut state)?;
                }
            }
        }
        let removed: BTreeSet<&str> = decisions
            .iter()
            .filter_map(|(name, decision)| match decision {
                Decision::Delete => Some(name.as_str()),
                _ => None,
            })
            .collect();
        // A Delete orphans the whole left cone of the field (INF-MERGE-03
        // drop side): the left table still names it here, before the
        // rewrite below removes the field.
        for (name, decision) in &decisions {
            if let Decision::Delete = decision {
                if let Some(left_id) = left_map.get(name.as_str()).copied() {
                    ctx.collect_cone(&merged, left_id, &mut state)?;
                }
            }
        }
        // A field the left side deleted orphans its left cone exactly as
        // a `Delete` decision does (R2-INF-MRG-01): the scan above found
        // the cone roots, and `merged` still holds the left nodes under
        // their left ids here, as for the `Delete` arm above.
        for root in left_deleted_roots {
            ctx.collect_cone(&merged, root, &mut state)?;
        }
        let table = merged
            .node_mut(root)
            .map_err(|_| Error::Encode("merged root disappeared"))?;
        let Inode::Table { fields } = table else {
            conflicts.push(String::new(), ConflictKind::KindMismatch)?;
            return Ok(Merge::Conflicts(conflicts.into_vec()));
        };
        fields.retain(|(name, _)| !removed.contains(name.as_str()));
        // Index the surviving fields once: a linear scan per addition is
        // quadratic in the table width (`additions x fields`).
        let mut pending: std::collections::HashMap<&str, NodeId> = additions
            .iter()
            .map(|(name, id)| (name.as_str(), *id))
            .collect();
        for (name, slot) in fields.iter_mut() {
            if let Some(id) = pending.remove(name.as_str()) {
                *slot = id;
            }
        }
        for (name, id) in &additions {
            if pending.contains_key(name.as_str()) {
                fields.push((name.clone(), *id));
            }
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0));
    }

    // Apply the nested merges (INF-MERGE-01): each `MergeNested` decision
    // mutates the merged copy of the left table in place. The root-table
    // application above never touches these fields, and node ids are
    // stable across imports, so the child table is found by name here.
    for (name, decision) in &decisions {
        let Decision::MergeNested(children) = decision else {
            continue;
        };
        let Some(root) = merged.root() else {
            return Err(Error::Encode("merged root disappeared"));
        };
        let table = match merged.get(root) {
            Some(Inode::Table { fields }) => fields
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, id)| *id),
            _ => None,
        };
        let Some(table) = table else {
            return Err(Error::Encode("merged nested table disappeared"));
        };
        apply_nested(
            &mut merged,
            right,
            table,
            children,
            &mut imported,
            &ctx,
            &mut state,
        )?;
    }

    apply_metadata(
        &mut merged,
        right,
        plan,
        &mut imported,
        &ctx,
        &mut state,
        &mut conflicts,
    )?;

    // Annotations and bindings whose subject was replaced by an import
    // follow the imported node; ones whose subject the decisions orphaned
    // are dropped (INF-MERGE-03, NF-MERGE01-01). This runs before the
    // canonical encode below, so the stale nodes it unroots are dropped
    // with the rest of the unselected fragments.
    let live = ctx.field_reachable(&merged)?;
    reconcile_metadata(&mut merged, &state.remap, &state.orphaned, &live);

    // The annotation take-right translation in `apply_metadata` can
    // fail after the field decisions (R2-INF-MRG-09): a right-hand
    // annotation whose subject has no home in the merged module cannot
    // be installed, so the merge conflicts instead of silently dropping
    // it. That is the only conflict source after the early return
    // above, so this check fires only for that case.
    if !conflicts.is_empty() {
        return Ok(Merge::Conflicts(conflicts.into_vec()));
    }

    // The output ceiling, checked BEFORE the canonical encode (INF-MERGE-04):
    // a clean merge imports at most one right-hand cone on top of the left
    // module, so the result can be twice an input, and refusing that only
    // after a full encode + decode pays the whole canonicalisation for a
    // module that is thrown away. Count what the encoder will keep — the
    // closure of `merged.roots()` — not the arena: `merged` still holds
    // every node a decision orphaned (the left cone a TakeRight replaced,
    // a deleted field's cone), and the encoder drops those with
    // `drop_unreachable`, so an arena count would refuse merges whose
    // output fits. The post-decode check below stays as the exact
    // backstop, so a miscount here can only ever refuse late, never
    // wrongly and never silently.
    if output_node_count(&merged)? > MAX_MERGE_NODES {
        return Err(Error::Limit {
            kind: "merge output nodes",
            limit: MAX_MERGE_NODES as u64,
        });
    }

    // Canonicalize: this drops any fragment nodes the selected subtree does not
    // reach and validates the result. The drop is explicit here (INF-04): a
    // merge keeps only the selected subtree, so the unselected fragment nodes
    // are orphaned by design, and the default fail-closed encode would
    // refuse them.
    let image = encode_with(
        &merged,
        EncodeOpts {
            drop_unreachable: true,
            ..EncodeOpts::default()
        },
    )?;
    let module = decode(&image)?;
    // A clean merge imports at most one right-hand cone on top of the left
    // module, so the result can be twice an input. Keep the returned module
    // under the same ceiling a caller needed to hand in. This is the exact
    // backstop for the pre-encode check above: it catches anything the
    // kept-node count missed, and it is what refused over-ceiling outputs
    // before INF-MERGE-04 — after paying the encode + decode.
    if module.node_count() > MAX_MERGE_NODES {
        return Err(Error::Limit {
            kind: "merge output nodes",
            limit: MAX_MERGE_NODES as u64,
        });
    }
    Ok(Merge::Clean(Box::new(module)))
}

/// Nodes the canonical encode of `merged` will keep: the closure of its
/// roots — the root table, binding targets, annotation subjects and
/// constraint expressions — the same root set `canonical_order` walks, so
/// the encoder emits exactly one record per counted node and `decode` of
/// the image reports this same count.
///
/// This is deliberately NOT `merged.node_count()`: the arena still holds
/// every node a decision orphaned, and counting those would refuse merges
/// whose output fits (INF-MERGE-04, test 4). It is also not the root-only
/// `field_reachable` set: a binding target or annotation subject no field
/// reaches is a root for the encoder, so it counts here (INF-MERGE-04,
/// test 5).
///
/// Uncharged: the walk visits each arena node at most once, and the arena
/// is bounded by construction — left holds at most `MAX_MERGE_NODES`
/// nodes (checked at the merge entry) and imports are capped at
/// `MAX_MERGE_NODES` by the same counter — so no input can stretch it
/// past O(`MAX_MERGE_NODES`). Charging it could tip a large legitimate
/// merge into `Limit("merge work")`, the INF-MERGE-06 failure mode, for a
/// check whose purpose is to avoid work. The merge entry already does
/// uncharged structural walks (`validate_structure`) on the same scale.
fn output_node_count(merged: &InfinityModule) -> Result<usize> {
    let mut live: BTreeSet<NodeId> = BTreeSet::new();
    let mut stack: Vec<NodeId> = merged.roots();
    while let Some(id) = stack.pop() {
        if !live.insert(id) {
            continue;
        }
        let node = merged.get(id).ok_or(Error::NodeRef(id.0))?;
        stack.extend(node.children());
    }
    Ok(live.len())
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

enum Decision {
    KeepLeft,
    TakeRight(NodeId),
    Delete,
    Conflict(ConflictKind),
    /// Both sides changed different nested fields of the same table; the
    /// children carry the per-field decisions, recursively. A child that
    /// itself conflicts makes the whole table a conflict instead (see
    /// `Ctx::decide`), so a `MergeNested` tree never contains a `Conflict`.
    MergeNested(Vec<(String, Decision)>),
}

/// The annotation/binding remap state threaded through the apply steps
/// (INF-MERGE-03, NF-MERGE01-01).
///
/// `remap` maps a left node to the imported node that replaced it, for
/// every node a `TakeRight` replaced; `orphaned` holds every node a
/// decision orphaned, whether or not it mapped. Grouping the two keeps
/// the apply functions under clippy's argument limit.
///
/// `shared_imports` maps a right node to the merged node an earlier
/// `TakeRight` already imported it as (R2-INF-MRG-06): one map for
/// the whole merge, so a cone shared by two fields — or by a field
/// and a binding — is imported once and the two aliases stay the
/// same node. `NodeId::NONE` means "not imported yet". Sized by
/// `right.node_count()` in `merge()`; `import_subtree` indexes it
/// by right-node index.
#[derive(Default)]
struct RemapState {
    remap: BTreeMap<NodeId, NodeId>,
    orphaned: BTreeSet<NodeId>,
    shared_imports: Vec<NodeId>,
}

/// One metadata triple offered as survivor evidence (R2-INF-MRG-01
/// round 3): the node one binding name, or one annotation subject or
/// constraint expression, names on each side. Grouped so
/// `survivor_witness` stays under clippy's argument limit.
struct SurvivorTriple {
    base: NodeId,
    left: NodeId,
    right: NodeId,
}

/// One structural shape of deleted base cone (R2-INF-MRG-01).
///
/// Deleted fields whose base cones are canonically structurally equal
/// share one group: the group counts how many deleted fields the shape
/// accounts for, so the candidate search can tell an exact accounting
/// (one orphaned cone per deleted field) from an excess that no deleted
/// field explains.
struct DeletedGroup {
    /// The fragment of the first deleted field's base cone in the group.
    fragment: InfinityModule,
    /// A base node id whose cone the fragment holds, for the cheap
    /// prefilter that runs before any fragment is built.
    base_root: NodeId,
    /// Every base node id whose cone the fragment holds (round-3 rework
    /// of the R2 review's Medium Alert 1): the union of these cones is
    /// what a base binding/annotation target is judged against, not the
    /// representative `base_root` alone -- a target inside ANY of them
    /// belongs to a deleted field.
    base_roots: Vec<NodeId>,
    /// How many deleted fields share this cone structure.
    count: usize,
}

/// One module-level component the field merge does not own.
enum BindingAction {
    TakeRight(NodeId),
    Delete,
}

#[derive(Default)]
struct MetaPlan {
    bindings: Vec<(String, BindingAction)>,
    /// `Some(new value)` applies the right-hand provenance.
    provenance: Option<Option<Provenance>>,
    /// `Some(new set)` applies the right-hand extensions.
    extensions: Option<Vec<(u64, Vec<u8>)>>,
    /// `Some(new set)` applies the right-hand annotations. The entries
    /// name right-hand nodes; `apply_metadata` translates them to merged
    /// node ids by field path before installing them (R2-INF-MRG-09).
    annotations: Option<Vec<Annotation>>,
}

/// One step of a field path from a module root (R2-INF-MRG-09).
///
/// `Field` names a table field; `Index` names a positional child — an
/// array element, or the child at that index of any other fixed-shape
/// variant. The two forms never mix at one parent: tables pair children
/// by field name, everything else positionally, exactly like the
/// `remap_cone` pairing rule.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSeg {
    Field(String),
    Index(usize),
}

/// Render a field path as a key string (R2-INF-MRG-09).
///
/// The root is the empty string; a table field appends `.` plus the
/// escaped name; a positional child appends `[index]`. The escaping
/// (`\`, `.`, `[`, `]`, `|` inside a name) keeps the rendering injective:
/// a field literally named `a.b` renders `.a\.b`, never `.a.b`, so two
/// different positions never share a key. The `|` escape is load-bearing
/// for the flat annotation key (R2-INF-MRG-09 round 2): `|` is the
/// component delimiter there, so an unescaped `|` in a field name would
/// be reinterpreted as a boundary and two different keys could collide.
fn format_path(path: &[PathSeg]) -> String {
    let mut out = String::new();
    for seg in path {
        match seg {
            PathSeg::Field(name) => {
                out.push('.');
                for character in name.chars() {
                    match character {
                        '\\' => out.push_str("\\\\"),
                        '.' => out.push_str("\\."),
                        '[' => out.push_str("\\["),
                        ']' => out.push_str("\\]"),
                        '|' => out.push_str("\\|"),
                        _ => out.push(character),
                    }
                }
            }
            PathSeg::Index(index) => {
                out.push('[');
                out.push_str(&index.to_string());
                out.push(']');
            }
        }
    }
    out
}

/// Escape free text for the flat annotation key (R2-INF-MRG-09 round 2).
///
/// The key is `code|subject|expr|text` with `|` as the component
/// delimiter, so a `|` inside the text would be reinterpreted as a
/// boundary and two different keys could collide. Escaping `\` first
/// and then `|` keeps the rendering injective, exactly like
/// `format_path`'s escaping; the text is the terminal component, so
/// this is defense-in-depth against any future component append or
/// reorder — it costs three lines and every component must be audited.
/// Applied after redaction, so the escaping never sees secret material.
fn escape_key_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            _ => out.push(character),
        }
    }
    out
}

/// Memoized `has_secret` answers per (module, node) within one
/// merge: whether the cone holds a secret, and the cone size the
/// answer was measured over (INF-MERGE-06). Factored out of the
/// `Ctx.secret_memo` field so the field type stays under
/// clippy's `type_complexity` threshold.
type SecretMemo = HashMap<(*const InfinityModule, NodeId), (bool, usize)>;

struct Ctx<'a> {
    base: &'a InfinityModule,
    left: &'a InfinityModule,
    right: &'a InfinityModule,
    budget: Cell<usize>,
    bytes: Cell<usize>,
    hash_secrets: Vec<Vec<u8>>,
    /// Text of every secret in the three inputs, for conflict labels.
    secret_texts: Vec<String>,
    /// Cumulative budget for redacting labels.
    redaction: Cell<usize>,
    /// Memoized `has_secret` answers per (module, node) within one
    /// merge, with the cone size each answer was measured over
    /// (INF-MERGE-06). The inputs are immutable and borrowed for the
    /// whole merge, so a pointer key is sound: the same allocation is
    /// the same module, and a different allocation is walked on its
    /// own merits.
    secret_memo: RefCell<SecretMemo>,
}

impl Ctx<'_> {
    /// A field name as a conflict path: redacted against every secret, escaped
    /// for the dotted path syntax.
    fn field_label(&self, name: &str) -> Result<String> {
        let mut budget = self.redaction.get();
        let redacted = crate::interop::redact_within(name, &self.secret_texts, &mut budget)?;
        self.redaction.set(budget);
        Ok(escape_field(&redacted))
    }

    fn charge(&self, nodes: usize) -> Result<()> {
        let remaining = self.budget.get();
        if remaining < nodes {
            return Err(Error::Limit {
                kind: "merge work",
                limit: MAX_MERGE_WORK as u64,
            });
        }
        self.budget.set(remaining - nodes);
        Ok(())
    }

    fn charge_bytes(&self, bytes: usize) -> Result<()> {
        let remaining = self.bytes.get();
        if remaining < bytes {
            return Err(Error::Limit {
                kind: "merge bytes",
                limit: MAX_MERGE_BYTES as u64,
            });
        }
        self.bytes.set(remaining - bytes);
        Ok(())
    }

    fn decide(
        &self,
        b: Option<NodeId>,
        l: Option<NodeId>,
        r: Option<NodeId>,
        depth: usize,
    ) -> Result<Decision> {
        // Secret material is never compared. Equality is an oracle
        // (`SECURITY.md` I-2), so a field that holds a secret on either side is
        // a conflict even when the two subtrees are byte-identical: the
        // `Conflict` then says nothing about whether the secrets match. Only a
        // field that both sides deleted is still a clean deletion -- and,
        // since INF-MERGE-07, a field one side deleted while the other kept
        // it unchanged from base (judged by structure, secrets by presence
        // only): deleting removes the secret instead of comparing it.
        if l.is_some() || r.is_some() {
            let left_secret = match l {
                Some(id) => self.has_secret(self.left, id)?,
                None => false,
            };
            let right_secret = match r {
                Some(id) => self.has_secret(self.right, id)?,
                None => false,
            };
            if left_secret || right_secret {
                // INF-MERGE-07: one side deleted the field and the other
                // kept it unchanged from base -- that deletion merges
                // cleanly. Deleting removes the secret instead of
                // comparing or preserving it, so the outcome cannot be
                // used to guess a secret value (`SECURITY.md` I-2), and
                // `unchanged_from_base` compares structure with secrets
                // by presence only, never by secret bytes. A rotated
                // secret therefore counts as unchanged: the merge cannot
                // tell the value changed without reading secret bytes,
                // and the rotation is dropped with the field. When the
                // keeper did change the field, the conflict stands, now
                // typed as the delete-vs-modify it is.
                if let Some(base_id) = b {
                    let keeper = match (l, r) {
                        (None, Some(id)) => Some((self.right, id)),
                        (Some(id), None) => Some((self.left, id)),
                        _ => None,
                    };
                    if let Some((keeper_module, keeper_id)) = keeper {
                        match self.unchanged_from_base(base_id, keeper_module, keeper_id) {
                            Ok(true) => return Ok(Decision::Delete),
                            Ok(false) => {
                                return Ok(Decision::Conflict(ConflictKind::DeleteModify));
                            }
                            // INF-MERGE-06: the budget died while proving
                            // the keeper unchanged. The conflict the guard
                            // already established stands instead of
                            // erroring; any other error still propagates.
                            Err(Error::Limit { .. }) => {
                                return Ok(Decision::Conflict(ConflictKind::DeleteModify));
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
                return Ok(Decision::Conflict(ConflictKind::ModifyModify));
            }
        }
        let left_eq_base = self.equal(self.base, b, self.left, l)?;
        let right_eq_base = self.equal(self.base, b, self.right, r)?;
        let left_eq_right = self.equal(self.left, l, self.right, r)?;

        if left_eq_base && right_eq_base {
            return Ok(Decision::KeepLeft);
        }
        if left_eq_right {
            // Both sides agree; prefer the right node so a value added on both
            // sides is carried once.
            return Ok(match r {
                Some(_) => Decision::TakeRight(r.expect("checked")),
                None => Decision::Delete,
            });
        }
        if left_eq_base {
            return Ok(match r {
                Some(id) => Decision::TakeRight(id),
                None => Decision::Delete,
            });
        }
        if right_eq_base {
            return Ok(Decision::KeepLeft);
        }
        // Both sides changed the field and disagree.
        let kind = if b.is_none() {
            ConflictKind::AddAdd
        } else if l.is_none() || r.is_none() {
            ConflictKind::DeleteModify
        } else {
            ConflictKind::ModifyModify
        };
        // Both sides changed a table field: try to settle it field by
        // field (INF-MERGE-01). The whole-field conflict above stands when
        // the shapes differ, when a nested field itself conflicts, or when
        // the recursion bound is reached.
        if depth < MAX_CONFLICT_DEPTH {
            if let Some(children) = self.try_nested_merge(b, l, r, depth)? {
                return Ok(Decision::MergeNested(children));
            }
        }
        Ok(Decision::Conflict(kind))
    }

    /// Try to settle a both-changed table field per nested field
    /// (INF-MERGE-01).
    ///
    /// Returns `Some(children)` when every nested field decides without a
    /// conflict — the children are the per-field decisions, themselves
    /// recursive — and `None` when the field must stay a whole-field
    /// conflict: a side is not a table, the base is not a table, or any
    /// nested field itself conflicts. The caller keeps the whole-field
    /// conflict kind it already computed; this function never reports a
    /// conflict of its own.
    fn try_nested_merge(
        &self,
        b: Option<NodeId>,
        l: Option<NodeId>,
        r: Option<NodeId>,
        depth: usize,
    ) -> Result<Option<Vec<(String, Decision)>>> {
        // INF-MERGE-06: when the remaining work budget cannot pay for
        // one more level of refinement, the whole-field conflict the
        // caller already established stands — no descent is started.
        if !self.refinement_affordable(self.cones(b, l, r)) {
            return Ok(None);
        }
        let (Some(left_id), Some(right_id)) = (l, r) else {
            // One side deleted the field: nothing to merge field by field.
            return Ok(None);
        };
        // The base must be a table too, when it exists: a base that is not
        // a table means the shape changed, and the parent's conflict
        // stands (`a_non_table_base_is_not_descended_into`).
        let base_fields = match b {
            Some(id) => match table_fields(self.base, id)? {
                Some(fields) => Some(fields),
                None => return Ok(None),
            },
            None => None,
        };
        let (Some(left_fields), Some(right_fields)) = (
            table_fields(self.left, left_id)?,
            table_fields(self.right, right_id)?,
        ) else {
            // Either side is not a table: the shapes differ.
            return Ok(None);
        };
        let names: BTreeSet<&str> = left_fields
            .keys()
            .chain(right_fields.keys())
            .copied()
            .collect();
        let mut children: Vec<(String, Decision)> = Vec::with_capacity(names.len());
        for name in names {
            let child_base = base_fields
                .as_ref()
                .and_then(|fields| fields.get(name))
                .copied();
            let child_left = left_fields.get(name).copied();
            let child_right = right_fields.get(name).copied();
            match self.decide(child_base, child_left, child_right, depth + 1) {
                Ok(Decision::Conflict(_)) => return Ok(None),
                Ok(decision) => children.push((name.to_string(), decision)),
                // INF-MERGE-06: the budget died while refining a
                // conflict the caller already established. The
                // whole-field conflict stands; any other error still
                // propagates.
                Err(Error::Limit { .. }) => return Ok(None),
                Err(error) => return Err(error),
            }
        }
        Ok(Some(children))
    }

    /// Compare two optional nodes across modules by their canonical subtree.
    ///
    /// A secret anywhere in either subtree makes the answer `false` without
    /// comparing bytes: the caller turns that into a conflict.
    fn equal(
        &self,
        first: &InfinityModule,
        a: Option<NodeId>,
        second: &InfinityModule,
        b: Option<NodeId>,
    ) -> Result<bool> {
        match (a, b) {
            (None, None) => Ok(true),
            (Some(_), None) | (None, Some(_)) => Ok(false),
            (Some(a), Some(b)) => {
                if self.has_secret(first, a)? || self.has_secret(second, b)? {
                    return Ok(false);
                }
                Ok(self.image(first, a)? == self.image(second, b)?)
            }
        }
    }

    /// Canonical bytes of one subtree: only the reachable cone, with every
    /// other root cleared, so equal subtrees in different modules agree.
    fn image(&self, module: &InfinityModule, id: NodeId) -> Result<Vec<u8>> {
        let fragment = subtree_fragment(module, id)?;
        self.charge(fragment.node_count())?;
        let encoded = encode(&fragment)?;
        self.charge_bytes(encoded.len())?;
        Ok(encoded)
    }

    /// Whether a kept subtree is unchanged from its base, comparing
    /// secrets by presence only (INF-MERGE-07).
    ///
    /// Both cones are compared as canonical fragments through
    /// [`InfinityModule::try_structurally_eq`], whose `node_eq`
    /// treats two secret nodes as equal regardless of their bytes
    /// (INF-07), so this answers "unchanged" without ever reading
    /// secret material: a rotated secret counts as unchanged, while
    /// a `Secret` on one side versus a `SecretRef` (or a plain value)
    /// on the other still counts as changed. Any fragment that cannot
    /// be prepared fails closed to "changed". The fragment node
    /// counts are charged to the merge work budget, like `image()`.
    ///
    /// Depth cannot flip an admitted keeper to "changed"
    /// (CAND-R2-INF-ENC-02-R3-DOC5-R1-F4-R1-F1-R1-F1, row 1511):
    /// `merge()` refuses any input past the default depth ceiling
    /// (`Limits::default().max_depth`, 4096) before `decide()` runs,
    /// a fragment's root is a field value at least one level below
    /// its module root, and secret-locator promotion adds at most
    /// one level on any path, so an admitted keeper's fragment
    /// always prepares at the default ceiling -- the 4096-deep
    /// boundary still merges as a clean deletion. The raised-limits
    /// comparison (`try_structurally_eq_with_limits`, row 1498) is
    /// therefore not used here: there is no merge-limits value to
    /// pass it, and a raised ceiling would change no observable
    /// merge outcome. Other prepare failures still fail closed: a
    /// keeper whose fragment cannot be prepared (for example, a
    /// promoted secret past the secret-bytes ceiling) reports a
    /// `DeleteModify` conflict instead of a clean deletion -- never
    /// a wrong merge.
    fn unchanged_from_base(
        &self,
        base_id: NodeId,
        keeper_module: &InfinityModule,
        keeper_id: NodeId,
    ) -> Result<bool> {
        let base_fragment = subtree_fragment(self.base, base_id)?;
        let keeper_fragment = subtree_fragment(keeper_module, keeper_id)?;
        self.charge(base_fragment.node_count() + keeper_fragment.node_count())?;
        Ok(base_fragment
            .try_structurally_eq(&keeper_fragment)
            .unwrap_or(false))
    }

    /// Whether a subtree reaches secret material, charging every node visited.
    ///
    /// Memoized per (module, node) within one merge (INF-MERGE-06):
    /// `decide()` asks the same node up to eight times (its own two
    /// walks plus two per `equal()` call), and the walks are the
    /// dominant cost on a large subtree. Only the queried node's
    /// answer is cached; a walk that errors caches nothing, so a
    /// failed walk never poisons the memo.
    fn has_secret(&self, module: &InfinityModule, id: NodeId) -> Result<bool> {
        let key = (module as *const InfinityModule, id);
        if let Some(&(found, _)) = self.secret_memo.borrow().get(&key) {
            return Ok(found);
        }
        let mut seen = BTreeSet::new();
        let mut stack = vec![id];
        let mut found = false;
        while let Some(current) = stack.pop() {
            if !seen.insert(current) {
                continue;
            }
            let Some(node) = module.get(current) else {
                return Err(Error::NodeRef(current.0));
            };
            if node.is_secret() {
                found = true;
            }
            let children = node.children();
            // Charge the references before pushing them: a wide node would
            // otherwise commit its whole child list to the stack first.
            self.charge(children.len())?;
            stack.extend(children);
        }
        self.charge(seen.len())?;
        self.secret_memo
            .borrow_mut()
            .insert(key, (found, seen.len()));
        Ok(found)
    }

    /// The cone size `has_secret` measured for one node, when it has
    /// been walked already (INF-MERGE-06). `None` means the node was
    /// never walked: the refinement pre-check treats that as
    /// "unknown" and proceeds, with the `Limit` catch as the backstop.
    fn cached_cone(&self, module: &InfinityModule, id: NodeId) -> Option<usize> {
        self.secret_memo
            .borrow()
            .get(&(module as *const InfinityModule, id))
            .map(|&(_, nodes)| nodes)
    }

    /// The measured cone sizes of one field's three sides, for the
    /// refinement pre-check (INF-MERGE-06). `None` per side that was
    /// never walked (or has no node).
    fn cones(&self, b: Option<NodeId>, l: Option<NodeId>, r: Option<NodeId>) -> [Option<usize>; 3] {
        [
            b.and_then(|id| self.cached_cone(self.base, id)),
            l.and_then(|id| self.cached_cone(self.left, id)),
            r.and_then(|id| self.cached_cone(self.right, id)),
        ]
    }

    /// Whether one more level of conflict refinement fits in the
    /// remaining work budget (INF-MERGE-06). One level costs up to
    /// `REFINEMENT_LEVEL_CHARGES_PER_NODE` per node of the refined
    /// cone, and the cone is the largest of the three sides' measured
    /// cones. When the remainder cannot pay for even one level, the
    /// refinement is not started: the parent conflict stands instead
    /// of a descent that can only die mid-way. An unmeasured cone
    /// (all three sides `None`) means "unknown" and the refinement
    /// proceeds.
    fn refinement_affordable(&self, cones: [Option<usize>; 3]) -> bool {
        let Some(largest) = cones.into_iter().flatten().max() else {
            return true;
        };
        self.budget.get() >= largest.saturating_mul(REFINEMENT_LEVEL_CHARGES_PER_NODE)
    }

    /// Describe a conflict inside two tables with dotted paths.
    ///
    /// The caller has already established that the two top-level values
    /// disagree. When both are tables *and the base agrees they are tables*,
    /// the disagreement is inside them: recurse per field so the report names
    /// `server.port` rather than `server`. A base that is not a table means the
    /// shape changed, and the parent's `ModifyModify` stands. A subtree that
    /// reaches a secret is never walked, and the depth is capped so a
    /// pathological shape cannot recurse without bound.
    ///
    /// Returns whether the refinement completed (`true`) or was
    /// truncated early (`false`, INF-MERGE-06): the budget pre-check
    /// fired, or a `Limit` stopped the descent. On truncation the
    /// caller pushes the parent path with the already-established
    /// kind, so the report names the conflict even though its leaves
    /// are unrefined. `Limit` errors from this frame's own walks are
    /// left to propagate — the caller maps them to truncation — while
    /// any other error still propagates as an error.
    fn nested_conflicts(
        &self,
        path: &str,
        b: Option<NodeId>,
        l: Option<NodeId>,
        r: Option<NodeId>,
        depth: usize,
        out: &mut ConflictSet,
    ) -> Result<bool> {
        if depth >= MAX_CONFLICT_DEPTH {
            return Ok(true);
        }
        // INF-MERGE-06: when the remaining work budget cannot pay for
        // one more level of refinement, stop here — the caller stands
        // the parent conflict for the unrefined remainder.
        if !self.refinement_affordable(self.cones(b, l, r)) {
            return Ok(false);
        }
        let (Some(left_id), Some(right_id)) = (l, r) else {
            return Ok(true);
        };
        if self.has_secret(self.left, left_id)? || self.has_secret(self.right, right_id)? {
            return Ok(true);
        }
        let base_fields = match b {
            Some(id) => match table_fields(self.base, id)? {
                Some(fields) => Some(fields),
                // The base is not a table while both sides are: the shape
                // changed, so this is the parent's conflict, not a child's.
                None => return Ok(true),
            },
            None => None,
        };
        let (Some(left_fields), Some(right_fields)) = (
            table_fields(self.left, left_id)?,
            table_fields(self.right, right_id)?,
        ) else {
            return Ok(true);
        };
        let names: BTreeSet<&str> = left_fields
            .keys()
            .chain(right_fields.keys())
            .copied()
            .collect();
        for name in names {
            let child_base = base_fields
                .as_ref()
                .and_then(|fields| fields.get(name))
                .copied();
            let child_left = left_fields.get(name).copied();
            let child_right = right_fields.get(name).copied();
            if let Decision::Conflict(kind) =
                self.decide(child_base, child_left, child_right, depth + 1)?
            {
                let child_path = format!("{path}.{}", self.field_label(name)?);
                let before = out.len();
                let complete = match self.nested_conflicts(
                    &child_path,
                    child_base,
                    child_left,
                    child_right,
                    depth + 1,
                    out,
                ) {
                    Ok(complete) => complete,
                    // INF-MERGE-06: the child's refinement was
                    // truncated by a `Limit`. Stop this frame too —
                    // the caller stands the parent path for the
                    // unrefined remainder. Any other error still
                    // propagates.
                    Err(Error::Limit { .. }) => return Ok(false),
                    Err(error) => return Err(error),
                };
                if !complete {
                    return Ok(false);
                }
                if out.len() == before {
                    out.push(child_path, kind)?;
                }
            }
        }
        Ok(true)
    }

    /// Compare the module-level components and plan how to apply the one-sided
    /// changes.
    fn metadata_plan(&self, conflicts: &mut ConflictSet) -> Result<MetaPlan> {
        let mut plan = MetaPlan::default();
        let base_map = binding_map(self.base)?;
        let left_map = binding_map(self.left)?;
        let right_map = binding_map(self.right)?;
        let names: BTreeSet<&str> = base_map
            .keys()
            .chain(left_map.keys())
            .chain(right_map.keys())
            .copied()
            .collect();
        for name in names {
            let b = base_map.get(name).copied();
            let l = left_map.get(name).copied();
            let r = right_map.get(name).copied();
            if self.equal(self.left, l, self.right, r)? {
                continue;
            }
            if self.equal(self.base, b, self.right, r)? {
                // Right is unchanged; keep the left binding (or its absence).
                continue;
            }
            if self.equal(self.base, b, self.left, l)? {
                match r {
                    Some(id) => plan
                        .bindings
                        .push((name.to_string(), BindingAction::TakeRight(id))),
                    None => plan
                        .bindings
                        .push((name.to_string(), BindingAction::Delete)),
                }
                continue;
            }
            conflicts.push("<bindings>".to_string(), ConflictKind::KindMismatch)?;
        }

        // Provenance: one block, compared through a redacted rendering. One
        // cumulative budget per block: an infallible replacement per field let
        // 10k entries x 1k secrets run for minutes (pass 2, #6). The budget
        // is shared with the extensions and annotations sections below
        // (INF-MERGE-05): the spent remainder is written back to
        // `self.redaction` after this block, so the three sections
        // together spend at most one `MAX_MERGE_WORK`, not one each.
        let mut provenance_budget = self.redaction.get();
        let left_key = provenance_key(self.left, &self.hash_secrets, &mut provenance_budget)?;
        let right_key = provenance_key(self.right, &self.hash_secrets, &mut provenance_budget)?;
        if left_key != right_key {
            let base_key = provenance_key(self.base, &self.hash_secrets, &mut provenance_budget)?;
            if base_key == left_key {
                plan.provenance = Some(self.right.provenance().cloned());
            } else if base_key != right_key {
                conflicts.push("<provenance>".to_string(), ConflictKind::KindMismatch)?;
            }
        }

        // INF-MERGE-05: write the spent provenance budget back. Without
        // this the extensions section below starts from a fresh full
        // budget and the sections together spend up to three times the
        // intended redaction work.
        self.redaction.set(provenance_budget);

        // Extensions: one set, sorted by tag, compared through redacted
        // payloads. A payload that is not text is redacted at the byte level
        // and hashed (INF-MERGE-02), so a set holding one next to a secret
        // compares like any other; only a redaction-budget exhaustion still
        // refuses the comparison and conflicts. A payload with no secret
        // beside it is hashed the same way (R2-INF-MRG-07) instead of
        // hex-encoded, and every hashed byte is charged to the merge-bytes
        // budget through `Ctx::charge_bytes`, so the comparison work is
        // visible there: a `Limit { kind: "merge bytes" }` from any of the
        // three keyings propagates as the merge's error, exactly like the
        // canonical-encoding charge in `Ctx::image`.
        let mut extensions_budget = self.redaction.get();
        let left_key = extensions_key(self.left, &mut extensions_budget, self)?;
        let right_key = extensions_key(self.right, &mut extensions_budget, self)?;
        if left_key.is_none() || right_key.is_none() {
            conflicts.push("<extensions>".to_string(), ConflictKind::KindMismatch)?;
        } else if left_key != right_key {
            let base_key = extensions_key(self.base, &mut extensions_budget, self)?;
            if left_key == base_key {
                plan.extensions = Some(self.right.extensions().to_vec());
            } else if right_key != base_key {
                conflicts.push("<extensions>".to_string(), ConflictKind::KindMismatch)?;
            }
        }

        // INF-MERGE-05: same write-back as the provenance section above,
        // so the annotation comparison that follows shares the budget the
        // provenance and extensions sections already spent.
        self.redaction.set(extensions_budget);

        // Annotations: base-aware like provenance and extensions
        // (R2-INF-MRG-09). The comparison is order-insensitive and
        // redacted, and a container subject keys by its field path from
        // the root (see `subject_key`), so an edit inside an annotated
        // container no longer counts as a different annotation. When
        // base agrees with one side, the other side's set is taken; only
        // a two-sided difference conflicts.
        let left_key = self.annotation_keys(self.left)?;
        let right_key = self.annotation_keys(self.right)?;
        if left_key != right_key {
            let base_key = self.annotation_keys(self.base)?;
            if base_key == left_key {
                plan.annotations = Some(self.right.annotations().to_vec());
            } else if base_key != right_key {
                conflicts.push("<annotations>".to_string(), ConflictKind::KindMismatch)?;
            }
        }
        Ok(plan)
    }

    fn annotation_keys(&self, module: &InfinityModule) -> Result<Vec<String>> {
        let secrets = crate::interop::secret_texts(module);
        let mut budget = self.redaction.get();
        let mut keys = Vec::with_capacity(module.annotations().len());
        for annotation in module.annotations() {
            let subject = self.subject_key(module, annotation.node)?;
            let (code, text, expr) = match &annotation.kind {
                AnnotationKind::Intent(text) => (0u8, text.clone(), String::new()),
                AnnotationKind::Constraint { source, expr } => {
                    (1, source.clone(), self.subject_key(module, *expr)?)
                }
                AnnotationKind::AiImmutable(flag) => (2, flag.to_string(), String::new()),
            };
            let text = escape_key_text(&crate::interop::redact_within(
                &text,
                &secrets,
                &mut budget,
            )?);
            keys.push(format!("{code}|{subject}|{expr}|{text}"));
        }
        self.redaction.set(budget);
        keys.sort();
        Ok(keys)
    }

    /// The comparison key for one annotation subject or constraint
    /// expression (R2-INF-MRG-09).
    ///
    /// A secret-bearing cone still keys `"SECRET"`: the key must never
    /// hold secret material and the outcome must never depend on secret
    /// equality. A leaf keys by the canonical image of its subtree, as
    /// before — a leaf has no contents below it, so its image IS the
    /// node (this also preserves the rename case in
    /// `inf_merge03_annotation_ghost_tests` test 7, where left annotates
    /// `f.x` and right annotates the renamed `f.z`, both `Int(10)`).
    /// A container keys by its field path from the root (`"P"` plus the
    /// path; the root itself is `"P"`), so an edit inside the container
    /// — a content change the field decisions already own — no longer
    /// renames its subject. A container with no path (unreachable from
    /// the root, or below an `Interpolate` or `SchemaField`, whose
    /// children are projections rather than positions) falls back to
    /// the image key, exactly as before: fail-closed, never guessed.
    fn subject_key(&self, module: &InfinityModule, id: NodeId) -> Result<String> {
        if self.has_secret(module, id)? {
            return Ok("SECRET".to_string());
        }
        let node = module.get(id).ok_or(Error::NodeRef(id.0))?;
        if node.children().is_empty() {
            return Ok(format!("I{}", hex(&self.image(module, id)?)));
        }
        match self.node_path(module, id)? {
            Some(path) => Ok(format!("P{}", format_path(&path))),
            None => Ok(format!("I{}", hex(&self.image(module, id)?))),
        }
    }

    /// The field path of `target` from `module`'s root, if the node
    /// occupies a stable position (R2-INF-MRG-09).
    ///
    /// The walk is depth-first from the root, in a deterministic order
    /// — table fields sorted by name (arena order may differ across
    /// modules), array and fixed-shape children by index — with a
    /// visited set, so a node shared by two fields takes the first path
    /// in that order on every side. Children of `Interpolate` and
    /// `SchemaField` are never descended into: their child lists are
    /// filtered or optional projections, so a positional pairing there
    /// could match unrelated nodes (the same rule `remap_cone` uses).
    /// A node the walk never reaches has no position to key by.
    /// Every visited node and edge is charged to the merge work budget,
    /// like `has_secret` charges its walk, so a hostile wide module
    /// fails closed with `Limit` instead of walking unbounded.
    fn node_path(&self, module: &InfinityModule, target: NodeId) -> Result<Option<Vec<PathSeg>>> {
        let Some(root) = module.root() else {
            return Ok(None);
        };
        let mut visited: BTreeSet<NodeId> = BTreeSet::new();
        // (node, path from the root). The stack pops in reverse push
        // order, so children are pushed in reverse deterministic order
        // to visit them in order.
        let mut stack: Vec<(NodeId, Vec<PathSeg>)> = vec![(root, Vec::new())];
        while let Some((id, path)) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            self.charge(1)?;
            if id == target {
                return Ok(Some(path));
            }
            let Some(node) = module.get(id) else {
                return Err(Error::NodeRef(id.0));
            };
            let children = node.children();
            self.charge(children.len())?;
            match node {
                Inode::Table { fields } | Inode::SchemaTable { fields, .. } => {
                    let mut named: Vec<(&str, NodeId)> = fields
                        .iter()
                        .map(|(name, child)| (name.as_str(), *child))
                        .collect();
                    named.sort_by(|a, b| a.0.cmp(b.0));
                    for (name, child) in named.into_iter().rev() {
                        let mut child_path = path.clone();
                        child_path.push(PathSeg::Field(name.to_string()));
                        stack.push((child, child_path));
                    }
                }
                Inode::Interpolate { .. } | Inode::SchemaField(_) => {
                    // Projections, not positions: never descend.
                }
                _ => {
                    for (index, child) in children.into_iter().enumerate().rev() {
                        let mut child_path = path.clone();
                        child_path.push(PathSeg::Index(index));
                        stack.push((child, child_path));
                    }
                }
            }
        }
        Ok(None)
    }

    /// The node a field path names in `module`, if the module holds
    /// that shape along the whole path (R2-INF-MRG-09).
    ///
    /// This mirrors `node_path`'s pairing rule exactly — field names
    /// for tables, indices for arrays and other fixed-shape variants,
    /// never through `Interpolate` or `SchemaField` — so a path read
    /// off one module resolves in another exactly when the second
    /// holds the same positions. Every step is charged to the merge
    /// work budget.
    fn resolve_path(&self, module: &InfinityModule, path: &[PathSeg]) -> Result<Option<NodeId>> {
        let Some(mut current) = module.root() else {
            return Ok(None);
        };
        for seg in path {
            self.charge(1)?;
            let Some(node) = module.get(current) else {
                return Err(Error::NodeRef(current.0));
            };
            match (node, seg) {
                (
                    Inode::Table { fields } | Inode::SchemaTable { fields, .. },
                    PathSeg::Field(name),
                ) => {
                    let Some(next) = fields
                        .iter()
                        .find(|(field, _)| field == name)
                        .map(|(_, id)| *id)
                    else {
                        return Ok(None);
                    };
                    current = next;
                }
                (Inode::Table { .. } | Inode::SchemaTable { .. }, PathSeg::Index(_)) => {
                    return Ok(None);
                }
                (Inode::Array { elements }, PathSeg::Index(index)) => {
                    let Some(next) = elements.get(*index).copied() else {
                        return Ok(None);
                    };
                    current = next;
                }
                (Inode::Interpolate { .. } | Inode::SchemaField(_), _) => return Ok(None),
                (_, PathSeg::Field(_)) => return Ok(None),
                (other, PathSeg::Index(index)) => {
                    let children = other.children();
                    let Some(next) = children.get(*index).copied() else {
                        return Ok(None);
                    };
                    current = next;
                }
            }
        }
        Ok(Some(current))
    }

    /// Translate a right-hand annotation set into merged node ids
    /// (R2-INF-MRG-09): each subject and constraint expression is
    /// located by its field path from the right root and resolved in
    /// the merged module, whose field structure is final by the time
    /// `apply_metadata` runs — or, for a node with no field path, by
    /// an unambiguous non-secret image match (`translate_by_image`,
    /// round 2). `None` when any subject or expression has no home
    /// in the merged module — its field was deleted, or reshaped by
    /// the field decisions, or its image match is absent or ambiguous
    /// — so the caller conflicts fail-closed instead of installing a
    /// partial set.
    fn translate_annotations(
        &self,
        from: &InfinityModule,
        into: &InfinityModule,
        annotations: &[Annotation],
    ) -> Result<Option<Vec<Annotation>>> {
        let mut out = Vec::with_capacity(annotations.len());
        for annotation in annotations {
            let Some(subject) = self.translate_node(from, into, annotation.node)? else {
                return Ok(None);
            };
            let kind = match &annotation.kind {
                AnnotationKind::Constraint { source, expr } => {
                    let Some(expr) = self.translate_node(from, into, *expr)? else {
                        return Ok(None);
                    };
                    AnnotationKind::Constraint {
                        source: source.clone(),
                        expr,
                    }
                }
                other => other.clone(),
            };
            out.push(Annotation {
                node: subject,
                kind,
            });
        }
        Ok(Some(out))
    }

    /// One node's merged counterpart, by field path (R2-INF-MRG-09).
    /// A node with no path in `from` (unreachable from its root, or
    /// below an `Interpolate` or `SchemaField`) falls back to an
    /// unambiguous non-secret image match (`translate_by_image`,
    /// round 2). `None` when the path does not resolve in `into`, or
    /// the pathless fallback finds no match or an ambiguous one.
    fn translate_node(
        &self,
        from: &InfinityModule,
        into: &InfinityModule,
        id: NodeId,
    ) -> Result<Option<NodeId>> {
        if let Some(path) = self.node_path(from, id)? {
            return self.resolve_path(into, &path);
        }
        // No field path: fall back to the image match below. A path
        // that exists in `from` but does not resolve in `into` never
        // reaches this arm — its field was deleted or reshaped, so the
        // annotation has no home and the merge conflicts (09k pins
        // this: falling back to an image there could adopt an
        // annotation onto an unrelated node).
        self.translate_by_image(from, into, id)
    }

    /// One pathless node's merged counterpart, by canonical image
    /// (R2-INF-MRG-09 round 2): the image of the node in `from`,
    /// matched against every node of `into`.
    ///
    /// The subject must be non-secret-bearing, and every candidate is
    /// skipped while secret-bearing BEFORE its image is computed — an
    /// image comparison that could hold secret bytes would make a
    /// Clean-vs-conflict outcome depend on secret equality (the I-11
    /// oracle class), so secret-bearing nodes are never image-matched
    /// on either side. Exactly one match translates; zero or two or
    /// more return `None` so the caller conflicts fail-closed. The
    /// image is annotation-text-independent (`subtree_fragment`
    /// copies no annotations), so the right-hand image (new text)
    /// equals the merged image (old text). In the take-right case the
    /// live counterpart always exists in merged (merged starts as
    /// `left.clone()` and pathless nodes sit under no field, so no
    /// field decision orphans or remaps them) and always matches, so
    /// exactly-one-match implies the match IS the live counterpart.
    /// Every `has_secret` walk and `image()` charges the merge work
    /// budget through the existing `charge` calls, and every scanned
    /// candidate is charged one unit BEFORE the secret check — a
    /// memoised `has_secret` hit charges nothing, so charging after
    /// the skip would let a hostile wide module rescan cached
    /// secret-bearing candidates for free. Charging first keeps the
    /// scan bounded: a hostile wide module fails closed with `Limit`
    /// instead of scanning unbounded.
    fn translate_by_image(
        &self,
        from: &InfinityModule,
        into: &InfinityModule,
        id: NodeId,
    ) -> Result<Option<NodeId>> {
        if self.has_secret(from, id)? {
            return Ok(None);
        }
        let image = self.image(from, id)?;
        let mut found: Option<NodeId> = None;
        for (index, _) in into.nodes().iter().enumerate() {
            let candidate = NodeId(index as u32);
            self.charge(1)?;
            if self.has_secret(into, candidate)? {
                continue;
            }
            if self.image(into, candidate)? == image {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(candidate);
            }
        }
        Ok(found)
    }

    /// Remap annotations and bindings off a left subtree that a `TakeRight`
    /// decision replaced with an imported copy of the right subtree
    /// (INF-MERGE-03, NF-MERGE01-01).
    ///
    /// `merged` holds the left module's nodes under their left ids (the
    /// merge starts as `left.clone()` and imports only append nodes), so
    /// the left cone is read from `merged` itself; `from` is the right
    /// module, and `merged_root` is the imported copy of `right_root`
    /// already in `merged`. The walk visits every node of the left cone —
    /// paired with the node at the same structural position in the right
    /// and imported cones when the shapes agree — and records two things
    /// in `state`:
    ///
    /// * `remap`: left node -> imported node, for nodes whose counterpart
    ///   exists. The first mapping wins: a left node shared by two
    ///   replaced fields maps to the copy reached first, in sorted field
    ///   order, and the other copy is left unannotated (the sharing
    ///   itself is broken by the double import, R2-INF-MRG-06).
    /// * `orphaned`: every node of the left cone, whether or not it
    ///   mapped, so the post-pass can tell a replaced node from a node
    ///   that was never in any field.
    ///
    /// Children are paired by field name for tables (left and right may
    /// list fields in different orders), by index for arrays, and
    /// positionally for the other fixed-shape variants (same variant on
    /// all three sides, same child layout). `Interpolate` and
    /// `SchemaField` never pair: their child lists are filtered or
    /// optional projections, so a positional pairing could match
    /// unrelated nodes. A shape change anywhere below a node stops the
    /// pairing for that subtree, but the walk still descends the left
    /// side so the orphaned set stays complete. Every visited node and
    /// every traversed edge is charged to the merge work budget, like
    /// `has_secret` charges its walk, so a hostile wide cone fails
    /// closed with `Limit` instead of walking unbounded.
    fn remap_cone(
        &self,
        merged: &InfinityModule,
        from: &InfinityModule,
        left_root: NodeId,
        right_root: NodeId,
        merged_root: NodeId,
        state: &mut RemapState,
    ) -> Result<()> {
        let mut visited: BTreeSet<NodeId> = BTreeSet::new();
        let mut stack: Vec<(NodeId, Option<(NodeId, NodeId)>)> =
            vec![(left_root, Some((right_root, merged_root)))];
        while let Some((left_id, pair)) = stack.pop() {
            if !visited.insert(left_id) {
                continue;
            }
            self.charge(1)?;
            state.orphaned.insert(left_id);
            let left_node = merged.get(left_id).ok_or(Error::NodeRef(left_id.0))?;
            // The left children to descend into, each with its
            // counterpart pair when one exists.
            let mut descend: Vec<(NodeId, Option<(NodeId, NodeId)>)> = Vec::new();
            match pair {
                None => {
                    for child in left_node.children() {
                        descend.push((child, None));
                    }
                }
                Some((right_id, merged_id)) => {
                    state.remap.entry(left_id).or_insert(merged_id);
                    let right_node = from.get(right_id).ok_or(Error::NodeRef(right_id.0))?;
                    let merged_node = merged.get(merged_id).ok_or(Error::NodeRef(merged_id.0))?;
                    match (left_node, right_node, merged_node) {
                        (
                            Inode::Table {
                                fields: left_fields,
                            },
                            Inode::Table {
                                fields: right_fields,
                            },
                            Inode::Table {
                                fields: merged_fields,
                            },
                        )
                        | (
                            Inode::SchemaTable {
                                fields: left_fields,
                                ..
                            },
                            Inode::SchemaTable {
                                fields: right_fields,
                                ..
                            },
                            Inode::SchemaTable {
                                fields: merged_fields,
                                ..
                            },
                        ) => {
                            let right_map: BTreeMap<&str, NodeId> = right_fields
                                .iter()
                                .map(|(name, id)| (name.as_str(), *id))
                                .collect();
                            let merged_map: BTreeMap<&str, NodeId> = merged_fields
                                .iter()
                                .map(|(name, id)| (name.as_str(), *id))
                                .collect();
                            for (name, child) in left_fields {
                                match (right_map.get(name.as_str()), merged_map.get(name.as_str()))
                                {
                                    (Some(right_child), Some(merged_child)) => {
                                        descend.push((*child, Some((*right_child, *merged_child))))
                                    }
                                    _ => descend.push((*child, None)),
                                }
                            }
                        }
                        (
                            Inode::Array {
                                elements: left_elements,
                            },
                            Inode::Array {
                                elements: right_elements,
                            },
                            Inode::Array {
                                elements: merged_elements,
                            },
                        ) => {
                            for (index, child) in left_elements.iter().enumerate() {
                                match (right_elements.get(index), merged_elements.get(index)) {
                                    (Some(right_child), Some(merged_child)) => {
                                        descend.push((*child, Some((*right_child, *merged_child))))
                                    }
                                    _ => descend.push((*child, None)),
                                }
                            }
                        }
                        (left, right, merged_node)
                            if std::mem::discriminant(left) == std::mem::discriminant(right)
                                && std::mem::discriminant(right)
                                    == std::mem::discriminant(merged_node)
                                && !matches!(
                                    left,
                                    Inode::Interpolate { .. } | Inode::SchemaField(_)
                                ) =>
                        {
                            // Fixed-shape variants: the child lists are
                            // positional projections of the node, so the
                            // same index is the same logical child on all
                            // three sides. A shorter list on either side
                            // leaves the tail unpaired.
                            let left_children = left.children();
                            let right_children = right.children();
                            let merged_children = merged_node.children();
                            for (index, child) in left_children.iter().enumerate() {
                                match (right_children.get(index), merged_children.get(index)) {
                                    (Some(right_child), Some(merged_child)) => {
                                        descend.push((*child, Some((*right_child, *merged_child))))
                                    }
                                    _ => descend.push((*child, None)),
                                }
                            }
                        }
                        _ => {
                            // The shapes differ below this node (a table
                            // became a leaf, a field was renamed, a
                            // variant changed): the subtree has no
                            // counterparts, but it is still orphaned.
                            for child in left_node.children() {
                                descend.push((child, None));
                            }
                        }
                    }
                }
            }
            self.charge(descend.len())?;
            stack.extend(descend);
        }
        Ok(())
    }

    /// Collect every node of the cone rooted at `root` in `module` into
    /// `state.orphaned` (INF-MERGE-03 drop side: a `Delete` decision orphans
    /// the whole left cone, so annotations and bindings naming its nodes
    /// must go with it when nothing else keeps them alive).
    fn collect_cone(
        &self,
        module: &InfinityModule,
        root: NodeId,
        state: &mut RemapState,
    ) -> Result<()> {
        let mut visited: BTreeSet<NodeId> = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            self.charge(1)?;
            state.orphaned.insert(id);
            let node = module.get(id).ok_or(Error::NodeRef(id.0))?;
            let children = node.children();
            self.charge(children.len())?;
            stack.extend(children);
        }
        Ok(())
    }

    /// The nodes reachable from the merged root table through field
    /// children only (INF-MERGE-03). Bindings and annotations are
    /// deliberately not seeds: a node kept alive only by a stale
    /// annotation or binding is exactly what the post-pass must recognise
    /// as orphaned. A node that survives through a field is live wherever
    /// else it is named.
    fn field_reachable(&self, merged: &InfinityModule) -> Result<BTreeSet<NodeId>> {
        let mut live: BTreeSet<NodeId> = BTreeSet::new();
        let Some(root) = merged.root() else {
            return Err(Error::Encode("merged root disappeared"));
        };
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if !live.insert(id) {
                continue;
            }
            self.charge(1)?;
            let node = merged.get(id).ok_or(Error::NodeRef(id.0))?;
            let children = node.children();
            self.charge(children.len())?;
            stack.extend(children);
        }
        Ok(live)
    }

    /// The nodes of the cone rooted at `root` in `module`.
    ///
    /// The same walk `collect_cone` does, but returning the set instead
    /// of recording it: the deleted-field scan needs each candidate cone
    /// (to tell whether left metadata names a node in it).
    /// Every visited node and edge is charged, like the other walks.
    fn cone_nodes(&self, module: &InfinityModule, root: NodeId) -> Result<BTreeSet<NodeId>> {
        let mut seen: BTreeSet<NodeId> = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            self.charge(1)?;
            let node = module.get(id).ok_or(Error::NodeRef(id.0))?;
            let children = node.children();
            self.charge(children.len())?;
            stack.extend(children);
        }
        Ok(seen)
    }

    /// Whether two cone fragments are canonically structurally equal
    /// (R2-INF-MRG-01), charging both fragments' node counts -- the same
    /// charging `unchanged_from_base` applies to its two fragments. A
    /// fragment that cannot be prepared counts as different, never as
    /// equal: an unpreparable cone is not collected on a guess.
    fn same_cone(&self, first: &InfinityModule, second: &InfinityModule) -> Result<bool> {
        self.charge(first.node_count() + second.node_count())?;
        Ok(first.try_structurally_eq(second).unwrap_or(false))
    }

    /// Base cone roots of fields the left side deleted (R2-INF-MRG-01).
    ///
    /// Walks the base, left and right tables in parallel from the roots,
    /// following field names: a field present in base but absent in left
    /// is a deletion by the left side, whether the right side kept it
    /// unchanged or deleted it too. The walk is independent of the
    /// decision tree on purpose: a nested deletion under a `KeepLeft`
    /// parent produces no decision at all, and a field both sides deleted
    /// produces no child decision inside a nested merge, so neither
    /// appears in the decisions the apply steps see. Only tables are
    /// descended into; a field whose value is not a table on either side
    /// cannot hide a nested deletion, and a shape change there is the
    /// decision tree's business (a conflict), not this walk's. A base
    /// table reached through two fields is walked once per left
    /// counterpart, so a left side that un-shared it still has both
    /// copies examined. Every visited table and field is charged.
    fn deleted_base_cones(&self) -> Result<Vec<NodeId>> {
        let mut deleted: Vec<NodeId> = Vec::new();
        let Some(base_root) = self.base.root() else {
            return Ok(deleted);
        };
        let Some(left_root) = self.left.root() else {
            return Ok(deleted);
        };
        let right_root = self.right.root();
        let mut visited: BTreeSet<(NodeId, Option<NodeId>)> = BTreeSet::new();
        let mut stack: Vec<(NodeId, Option<NodeId>, Option<NodeId>)> =
            vec![(base_root, Some(left_root), right_root)];
        while let Some((base_id, left_id, right_id)) = stack.pop() {
            if !visited.insert((base_id, left_id)) {
                continue;
            }
            self.charge(1)?;
            let Some(base_fields) = table_fields(self.base, base_id)? else {
                continue;
            };
            self.charge(base_fields.len())?;
            let left_fields = match left_id {
                Some(id) => table_fields(self.left, id)?,
                None => None,
            };
            let right_fields = match right_id {
                Some(id) => table_fields(self.right, id)?,
                None => None,
            };
            for (name, base_child) in &base_fields {
                let left_child = left_fields
                    .as_ref()
                    .and_then(|fields| fields.get(*name))
                    .copied();
                let right_child = right_fields
                    .as_ref()
                    .and_then(|fields| fields.get(*name))
                    .copied();
                match left_child {
                    None => deleted.push(*base_child),
                    Some(left_child_id) => {
                        if table_fields(self.base, *base_child)?.is_some()
                            && table_fields(self.left, left_child_id)?.is_some()
                        {
                            stack.push((*base_child, Some(left_child_id), right_child));
                        }
                    }
                }
            }
        }
        Ok(deleted)
    }

    /// The index of the group whose fragment matches `fragment`, if any
    /// (R2-INF-MRG-01). Each comparison is charged through `same_cone`;
    /// a budget failure propagates instead of counting as "different".
    fn matching_group(
        &self,
        groups: &mut [DeletedGroup],
        fragment: &InfinityModule,
    ) -> Result<Option<usize>> {
        for (index, group) in groups.iter_mut().enumerate() {
            if self.same_cone(&group.fragment, fragment)? {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    /// Left cone roots orphaned by a field the left side deleted
    /// (R2-INF-MRG-01), for the post-pass to drop with the field.
    ///
    /// Node ids are independent across modules, so the correspondence
    /// between a deleted field's base cone and the left cone it left
    /// behind is structural, never by id or by value alone: a candidate
    /// is a node the left root no longer reaches whose whole cone is
    /// canonically structurally equal to the base cone (secrets by
    /// presence only -- the same matcher `unchanged_from_base` uses, so a
    /// secret-bearing deleted field matches without ever reading secret
    /// bytes). A cone that merely holds the same value does not match:
    /// the match is on the whole cone, root to leaves.
    ///
    /// Candidates are accountable to deleted fields: a shape shared by
    /// `d` deleted fields accounts for at most `d` orphaned cones, so
    /// two identical deleted fields legitimately match two orphaned
    /// cones, while one deleted field and two identical orphaned cones
    /// is an excess no deleted field explains. An excess fails closed:
    /// when left metadata names a node in any excess cone, the merge
    /// reports `<annotations>` / `<bindings>` (the audit's alternative)
    /// instead of guessing which cone was deleted; when no metadata
    /// names them, nothing is collected -- the encoder drops those nodes
    /// anyway. A deleted cone with no orphaned counterpart (the left
    /// side rebuilt the module without it) collects nothing, and its
    /// metadata -- now naming a node no field reaches, like the
    /// binding-only node in the no-op guard -- is kept. A sole orphaned
    /// candidate is collected only when no all-sides-unchanged metadata
    /// proves it is some other node (round-3 rework of the R2 review's
    /// Medium Alert 1): a candidate an unchanged binding or annotation
    /// names, whose base target lies outside the union of every base
    /// cone in the group and survives only through metadata, is a
    /// proven survivor and is preserved, not collected.
    ///
    /// Every fragment built and every comparison is charged to the merge
    /// work budget, so a hostile wide cone fails closed with `Limit`.
    fn scan_deleted_left_cones(&self, conflicts: &mut ConflictSet) -> Result<Vec<NodeId>> {
        let deleted = self.deleted_base_cones()?;
        if deleted.is_empty() {
            return Ok(Vec::new());
        }
        let live = self.field_reachable(self.left)?;
        let orphaned: Vec<NodeId> = (0..self.left.node_count())
            .map(|index| NodeId(index as u32))
            .filter(|id| !live.contains(id))
            .collect();
        let mut groups: Vec<DeletedGroup> = Vec::new();
        for base_root in deleted {
            let fragment = subtree_fragment(self.base, base_root)?;
            self.charge(fragment.node_count())?;
            match self.matching_group(&mut groups, &fragment)? {
                Some(index) => {
                    groups[index].count += 1;
                    groups[index].base_roots.push(base_root);
                }
                None => groups.push(DeletedGroup {
                    fragment,
                    base_root,
                    base_roots: vec![base_root],
                    count: 1,
                }),
            }
        }
        // Group-independent survivor evidence, built once (round-3
        // rework of the R2 review's Medium Alert 1): the nodes the base
        // root still reaches through fields, and every base node's field
        // parents (for walking up from a binding/annotation target to
        // the cone that matches a candidate).
        let base_live = self.field_reachable(self.base)?;
        let base_parents = self.base_parent_map()?;
        let mut roots: Vec<NodeId> = Vec::new();
        for group in &groups {
            roots.extend(self.resolve_deleted_group(
                group,
                &orphaned,
                &base_live,
                &base_parents,
                conflicts,
            )?);
        }
        roots.sort();
        roots.dedup();
        Ok(roots)
    }

    /// Resolve one group of structurally identical deleted base cones
    /// (R2-INF-MRG-01): find the orphaned left cones that match it and
    /// apply the accounting rule -- collect when the survivors are
    /// accountable to deleted fields, conflict (via `conflicts`) when an
    /// excess has metadata at stake, collect nothing otherwise.
    ///
    /// There is deliberately NO binding-based exclusion here (round-2
    /// rework of the R1 review's Medium M2): a left binding retargeted
    /// onto a deleted cone names the same component by name, so name
    /// equality cannot prove the candidate is some other node, and
    /// structural target equality cannot prove identity for same-valued
    /// retargets. The excess-candidate conflict is the fail-closed
    /// answer instead. The same removal closes Medium M1: with no
    /// "elsewhere" judgment left, no candidate can be judged against
    /// the wrong cone of a shared-shape group.
    ///
    /// Round-3 rework of the R2 review's Medium Alert 1: the accounting
    /// above is NOT sufficient on its own. When the left side rebuilt
    /// the module without the deleted cone, a pre-existing binding-only
    /// cone with the same structure becomes the sole candidate, and
    /// collecting it silently drops metadata unchanged on all three
    /// sides. Before collecting on the `candidates.len() <= group.count`
    /// path, `proven_survivors` therefore removes every candidate an
    /// all-sides-unchanged binding or annotation proves is some other
    /// node: the base target lies outside the union of EVERY base cone
    /// in the group (not the representative alone), survives only
    /// through metadata (it is not field-reachable in base), and its
    /// cone -- and the right side's -- agrees structurally with the
    /// candidate's. This is not the removed R1 exclusion restored: the
    /// R1 rule fired on name equality alone, so a retargeted binding
    /// excluded the true deleted cone; this rule additionally requires
    /// the base target to be metadata-only and both other sides to
    /// agree structurally, which is what keeps the M2 retargets
    /// (tests 19/20) collecting. The excess path below is unchanged
    /// and still fails closed whenever more candidates exist than
    /// deleted fields account for.
    fn resolve_deleted_group(
        &self,
        group: &DeletedGroup,
        orphaned: &[NodeId],
        base_live: &BTreeSet<NodeId>,
        base_parents: &BTreeMap<NodeId, Vec<NodeId>>,
        conflicts: &mut ConflictSet,
    ) -> Result<Vec<NodeId>> {
        let base_node = self
            .base
            .get(group.base_root)
            .ok_or(Error::NodeRef(group.base_root.0))?;
        let mut candidates: Vec<NodeId> = Vec::new();
        for id in orphaned {
            let node = self.left.get(*id).ok_or(Error::NodeRef(id.0))?;
            if !same_shape_head(base_node, node) {
                continue;
            }
            let fragment = subtree_fragment(self.left, *id)?;
            if self.same_cone(&fragment, &group.fragment)? {
                candidates.push(*id);
            }
        }
        if candidates.len() <= group.count {
            let survivors = self.proven_survivors(group, &candidates, base_live, base_parents)?;
            return Ok(candidates
                .into_iter()
                .filter(|candidate| !survivors.contains(candidate))
                .collect());
        }
        let (annotations_at_stake, bindings_at_stake) = self.metadata_names_cones(&candidates)?;
        if annotations_at_stake {
            conflicts.push("<annotations>".to_string(), ConflictKind::KindMismatch)?;
        }
        if bindings_at_stake {
            conflicts.push("<bindings>".to_string(), ConflictKind::KindMismatch)?;
        }
        Ok(Vec::new())
    }

    /// The field-parent of every base node (R2-INF-MRG-01 round 3).
    ///
    /// Built once per deleted-field scan: the survivor check walks up
    /// from a base binding/annotation target to the cone that matches a
    /// candidate, and a node can have several field parents (shared
    /// cones), so every parent is recorded. Every node and edge is
    /// charged, like the other walks.
    fn base_parent_map(&self) -> Result<BTreeMap<NodeId, Vec<NodeId>>> {
        let mut parents: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        for (index, node) in self.base.nodes().iter().enumerate() {
            self.charge(1)?;
            let id = NodeId(index as u32);
            let children = node.children();
            self.charge(children.len())?;
            for child in children {
                parents.entry(child).or_default().push(id);
            }
        }
        Ok(parents)
    }

    /// Candidates that are proven survivors of this deleted group
    /// (R2-INF-MRG-01 round 3, R2 review Medium Alert 1): an orphaned
    /// left cone that an all-sides-unchanged binding or annotation
    /// proves is some other node than the deleted field's leftover, so
    /// collecting it would silently drop metadata unchanged on all three
    /// sides.
    ///
    /// A candidate is a proven survivor when some metadata triple
    /// witnesses it through `survivor_witness`: a binding name, or an
    /// annotation subject or constraint expression, that names a node
    /// inside the candidate's left cone, names a base node outside the
    /// union of EVERY base cone in the group and not field-reachable in
    /// base, and agrees structurally on the right side too. The union
    /// (not the representative alone) is what keeps the M1 shape
    /// collecting: with two identical deleted fields `f` and `h`, a
    /// binding into `h.x` lies inside the union, so neither cone is a
    /// survivor. The metadata-only condition is what keeps the M2
    /// retargets collecting: their base targets live under a surviving
    /// field, so the orphaned candidate is not needed to keep them.
    /// Every fragment built and every comparison is charged to the
    /// merge work budget, so a hostile annotation flood fails closed
    /// with `Limit`.
    fn proven_survivors(
        &self,
        group: &DeletedGroup,
        candidates: &[NodeId],
        base_live: &BTreeSet<NodeId>,
        base_parents: &BTreeMap<NodeId, Vec<NodeId>>,
    ) -> Result<BTreeSet<NodeId>> {
        let mut deleted_union: BTreeSet<NodeId> = BTreeSet::new();
        for base_root in &group.base_roots {
            deleted_union.extend(self.cone_nodes(self.base, *base_root)?);
        }
        let base_bindings = binding_map(self.base)?;
        let left_bindings = binding_map(self.left)?;
        let right_bindings = binding_map(self.right)?;
        let mut survivors: BTreeSet<NodeId> = BTreeSet::new();
        for candidate in candidates {
            let left_cone = self.cone_nodes(self.left, *candidate)?;
            let candidate_fragment = subtree_fragment(self.left, *candidate)?;
            for (name, left_target) in &left_bindings {
                if !left_cone.contains(left_target) {
                    continue;
                }
                let Some(base_target) = base_bindings.get(*name) else {
                    continue;
                };
                let Some(right_target) = right_bindings.get(*name) else {
                    continue;
                };
                if self.survivor_witness(
                    &deleted_union,
                    base_live,
                    base_parents,
                    &candidate_fragment,
                    SurvivorTriple {
                        base: *base_target,
                        left: *left_target,
                        right: *right_target,
                    },
                )? {
                    survivors.insert(*candidate);
                    break;
                }
            }
            if survivors.contains(candidate) {
                continue;
            }
            'annotations: for left_annotation in self.left.annotations() {
                for left_anchor in annotation_anchors(left_annotation) {
                    let Some(left_anchor) = left_anchor else {
                        continue;
                    };
                    if !left_cone.contains(&left_anchor) {
                        continue;
                    }
                    for base_annotation in self.base.annotations() {
                        for base_anchor in annotation_anchors(base_annotation) {
                            let Some(base_anchor) = base_anchor else {
                                continue;
                            };
                            for right_annotation in self.right.annotations() {
                                for right_anchor in annotation_anchors(right_annotation) {
                                    let Some(right_anchor) = right_anchor else {
                                        continue;
                                    };
                                    if self.survivor_witness(
                                        &deleted_union,
                                        base_live,
                                        base_parents,
                                        &candidate_fragment,
                                        SurvivorTriple {
                                            base: base_anchor,
                                            left: left_anchor,
                                            right: right_anchor,
                                        },
                                    )? {
                                        survivors.insert(*candidate);
                                        break 'annotations;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(survivors)
    }

    /// Whether one metadata triple proves `candidate_fragment`'s
    /// candidate is a survivor (R2-INF-MRG-01 round 3, R2 review Medium
    /// Alert 1). The triple names one node on each side: the base node
    /// must lie outside the union of every base cone in the group and
    /// must not be field-reachable in base (the value survives only
    /// through metadata); the named sub-cones must agree structurally
    /// on all three sides; and some ancestor-or-self of the base node
    /// must have the candidate's whole cone (the base node itself when
    /// the metadata names the candidate root, an ancestor when it names
    /// a child of a table twin).
    ///
    /// The ancestor walk needs no union/liveness re-check: both sets
    /// are descendant-closed, so an ancestor of an outside, non-live
    /// node is outside and non-live too. A candidate with only partial
    /// evidence -- a binding the right side retargeted or deleted, for
    /// instance -- is NOT a proven survivor: the metadata plan has
    /// already decided such a binding's fate (`TakeRight`/`Delete`/a
    /// conflict), so collecting the cone cannot silently drop a binding
    /// all three sides kept.
    ///
    /// Known residual (documented, not hidden): a left side that
    /// deletes the field, destroys the genuine twin node entirely, and
    /// retargets the binding onto the deleted leaf produces inputs
    /// observationally identical to a genuine rebuilt-left survivor, so
    /// no structural check can tell them apart and this rule preserves
    /// the ghost there. That shape needs a deliberate double change
    /// (drop the twin AND retarget); the fail-closed alternative --
    /// conflicting on every survivor shape -- would refuse every
    /// genuine rebuild, so preservation is the trade the reviewer
    /// asked for ("preserve proven survivors").
    fn survivor_witness(
        &self,
        deleted_union: &BTreeSet<NodeId>,
        base_live: &BTreeSet<NodeId>,
        base_parents: &BTreeMap<NodeId, Vec<NodeId>>,
        candidate_fragment: &InfinityModule,
        triple: SurvivorTriple,
    ) -> Result<bool> {
        if deleted_union.contains(&triple.base) {
            return Ok(false);
        }
        if base_live.contains(&triple.base) {
            return Ok(false);
        }
        let base_head = self
            .base
            .get(triple.base)
            .ok_or(Error::NodeRef(triple.base.0))?;
        let left_head = self
            .left
            .get(triple.left)
            .ok_or(Error::NodeRef(triple.left.0))?;
        let right_head = self
            .right
            .get(triple.right)
            .ok_or(Error::NodeRef(triple.right.0))?;
        if !same_shape_head(base_head, left_head) || !same_shape_head(right_head, left_head) {
            return Ok(false);
        }
        let base_fragment = subtree_fragment(self.base, triple.base)?;
        let left_fragment = subtree_fragment(self.left, triple.left)?;
        if !self.same_cone(&base_fragment, &left_fragment)? {
            return Ok(false);
        }
        let right_fragment = subtree_fragment(self.right, triple.right)?;
        if !self.same_cone(&right_fragment, &left_fragment)? {
            return Ok(false);
        }
        let mut stack = vec![triple.base];
        let mut seen: BTreeSet<NodeId> = BTreeSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            let ancestor_fragment = subtree_fragment(self.base, id)?;
            if self.same_cone(&ancestor_fragment, candidate_fragment)? {
                return Ok(true);
            }
            if let Some(parents) = base_parents.get(&id) {
                stack.extend(parents.iter().copied());
            }
        }
        Ok(false)
    }

    /// Whether left metadata names any node in any of `cones`
    /// (R2-INF-MRG-01): an annotation subject or constraint expression,
    /// or a binding target, inside one of the cones puts that kind of
    /// metadata at stake for the ambiguity conflict.
    fn metadata_names_cones(&self, cones: &[NodeId]) -> Result<(bool, bool)> {
        let mut union: BTreeSet<NodeId> = BTreeSet::new();
        for id in cones {
            union.extend(self.cone_nodes(self.left, *id)?);
        }
        let mut annotations = false;
        let mut bindings = false;
        for annotation in self.left.annotations() {
            if union.contains(&annotation.node) {
                annotations = true;
            }
            if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
                if union.contains(expr) {
                    annotations = true;
                }
            }
        }
        for (_, target) in self.left.bindings() {
            if union.contains(target) {
                bindings = true;
            }
        }
        Ok((annotations, bindings))
    }
}

// ---------------------------------------------------------------------------
// Applying a clean merge
// ---------------------------------------------------------------------------

fn apply_metadata(
    merged: &mut InfinityModule,
    right: &InfinityModule,
    plan: MetaPlan,
    imported: &mut usize,
    ctx: &Ctx,
    state: &mut RemapState,
    conflicts: &mut ConflictSet,
) -> Result<()> {
    if !plan.bindings.is_empty() {
        let mut bindings: BTreeMap<String, NodeId> = merged.bindings().iter().cloned().collect();
        for (name, action) in plan.bindings {
            match action {
                BindingAction::Delete => {
                    bindings.remove(&name);
                }
                BindingAction::TakeRight(id) => {
                    let old = bindings.get(&name).copied();
                    let (copied, nodes) =
                        import_subtree(merged, right, id, &mut state.shared_imports)?;
                    *imported = imported.saturating_add(nodes);
                    if *imported > MAX_MERGE_NODES {
                        return Err(Error::Limit {
                            kind: "merge imported nodes",
                            limit: MAX_MERGE_NODES as u64,
                        });
                    }
                    bindings.insert(name, copied);
                    // The old binding target's cone is replaced by the
                    // import (INF-MERGE-03): annotations and bindings
                    // naming its nodes follow it, as for a field. A
                    // binding the left side never had has no old cone.
                    if let Some(old) = old {
                        ctx.remap_cone(merged, right, old, id, copied, state)?;
                    }
                }
            }
        }
        merged.clear_bindings();
        for (name, id) in bindings {
            merged.bind(name, id);
        }
    }
    if let Some(provenance) = plan.provenance {
        merged.set_provenance(provenance);
    }
    if let Some(extensions) = plan.extensions {
        merged.set_extensions(extensions);
    }
    if let Some(annotations) = plan.annotations {
        // The right-hand set is taken: translate its subjects (and
        // constraint expressions) from right node ids to merged node
        // ids by field path, then install the set whole. A subject or
        // expression with no home in the merged module — its field was
        // deleted, or reshaped by the field decisions — cannot be
        // installed, so the merge conflicts instead of silently
        // installing a partial set (R2-INF-MRG-09).
        match ctx.translate_annotations(right, merged, &annotations)? {
            Some(translated) => {
                merged.clear_annotations();
                for annotation in translated {
                    merged.annotate(annotation.node, annotation.kind);
                }
            }
            None => {
                conflicts.push("<annotations>".to_string(), ConflictKind::KindMismatch)?;
            }
        }
    }
    Ok(())
}

/// Apply the per-field decisions of one nested table merge (INF-MERGE-01)
/// to the merged copy of the left table.
///
/// `table` is the node in `into` holding the left table. Its field list is
/// rewritten once, mirroring the root-table application in `merge`:
/// `TakeRight` slots are imported from `from` and replaced (or added, when
/// the right side added the nested field), `Delete` slots are removed, and
/// `MergeNested` children recurse into their own table. The child ids are
/// read before any import — imports append nodes, so those ids stay valid
/// — and the recursion depth is bounded by construction: the decision tree
/// was built under `MAX_CONFLICT_DEPTH`. `TakeRight` and `Delete` arms
/// also record the replacement in `state` (see `Ctx::remap_cone`), so
/// annotations and bindings follow the import
/// (INF-MERGE-03, NF-MERGE01-01); the `slots` snapshot below is what
/// names the left cone, since the table still holds the left ids until
/// the rewrite at the end of this function.
fn apply_nested(
    into: &mut InfinityModule,
    from: &InfinityModule,
    table: NodeId,
    decisions: &[(String, Decision)],
    imported: &mut usize,
    ctx: &Ctx,
    state: &mut RemapState,
) -> Result<()> {
    // Snapshot the table's current field slots before any import: the
    // borrow must end before `import_subtree` takes `into` mutably.
    let slots: Vec<(String, NodeId)> = match into.get(table) {
        Some(Inode::Table { fields }) => fields.clone(),
        _ => return Err(Error::Encode("merged nested table disappeared")),
    };
    // Copy right-hand subtrees before mutating the table, so the fragment
    // import never sees a borrowed table (same order as the root apply).
    let mut additions: Vec<(String, NodeId)> = Vec::new();
    let mut nested: Vec<(NodeId, &[(String, Decision)])> = Vec::new();
    let mut removed: BTreeSet<&str> = BTreeSet::new();
    for (name, decision) in decisions {
        match decision {
            Decision::KeepLeft => {}
            Decision::TakeRight(id) => {
                let (copied, nodes) = import_subtree(into, from, *id, &mut state.shared_imports)?;
                *imported = imported.saturating_add(nodes);
                if *imported > MAX_MERGE_NODES {
                    return Err(Error::Limit {
                        kind: "merge imported nodes",
                        limit: MAX_MERGE_NODES as u64,
                    });
                }
                additions.push((name.clone(), copied));
                // The nested slot's left cone is replaced by the import
                // (INF-MERGE-03, NF-MERGE01-01), exactly as at the root.
                // The snapshot still holds the left id: the rewrite has
                // not run yet. A field the left side never had has no
                // left cone to walk.
                if let Some(left_id) = slots
                    .iter()
                    .find(|(field, _)| field == name)
                    .map(|(_, id)| *id)
                {
                    ctx.remap_cone(into, from, left_id, *id, copied, state)?;
                }
            }
            Decision::Delete => {
                // The nested slot's left cone is orphaned by the delete
                // (INF-MERGE-03 drop side).
                if let Some(left_id) = slots
                    .iter()
                    .find(|(field, _)| field == name)
                    .map(|(_, id)| *id)
                {
                    ctx.collect_cone(into, left_id, state)?;
                }
                removed.insert(name.as_str());
            }
            Decision::MergeNested(children) => {
                let child = slots
                    .iter()
                    .find(|(field, _)| field == name)
                    .map(|(_, id)| *id)
                    .ok_or(Error::Encode("merged nested table disappeared"))?;
                nested.push((child, children.as_slice()));
            }
            Decision::Conflict(_) => {
                // A `MergeNested` tree never contains a conflict: the
                // parent `decide` fell back to the whole-field conflict
                // instead. Fail closed if one ever appears.
                return Err(Error::Encode("nested merge holds a conflict"));
            }
        }
    }
    // Rewrite this table's field list once: drop the deletes, replace the
    // imported slots, append the added ones, and keep the canonical field
    // order — the same shape as the root-table application.
    let table_node = into
        .node_mut(table)
        .map_err(|_| Error::Encode("merged nested table disappeared"))?;
    let Inode::Table { fields } = table_node else {
        return Err(Error::Encode("merged nested table disappeared"));
    };
    fields.retain(|(name, _)| !removed.contains(name.as_str()));
    let mut pending: std::collections::HashMap<&str, NodeId> = additions
        .iter()
        .map(|(name, id)| (name.as_str(), *id))
        .collect();
    for (name, slot) in fields.iter_mut() {
        if let Some(id) = pending.remove(name.as_str()) {
            *slot = id;
        }
    }
    for (name, id) in &additions {
        if pending.contains_key(name.as_str()) {
            fields.push((name.clone(), *id));
        }
    }
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    // Recurse into the nested tables: their node ids were read before this
    // rewrite and are unaffected by it.
    for (child, children) in nested {
        apply_nested(into, from, child, children, imported, ctx, state)?;
    }
    Ok(())
}

/// Repoint and prune annotations and bindings after the field decisions
/// (INF-MERGE-03, NF-MERGE01-01).
///
/// First, every recorded replacement is applied, but only where the old
/// node is no longer live: an annotation or binding whose subject still
/// survives through a field keeps its original node (the replacement
/// broke a sharing, it did not orphan the value). `repoint_annotations`
/// moves both subjects and constraint expressions and drops the exact
/// duplicates a repoint can create. Then every annotation and binding
/// naming a node the decisions orphaned — in `orphaned` and not live —
/// is dropped: its home is gone, so keeping it would ghost the stale
/// value back into the module. A node that was never orphaned is kept
/// even when it is not field-reachable (a binding-only node, for
/// instance): the merge replaced nothing under it.
fn reconcile_metadata(
    merged: &mut InfinityModule,
    remap: &BTreeMap<NodeId, NodeId>,
    orphaned: &BTreeSet<NodeId>,
    live: &BTreeSet<NodeId>,
) {
    if remap.is_empty() && orphaned.is_empty() {
        return;
    }
    for (old, new) in remap {
        if !live.contains(old) {
            merged.repoint_annotations(*old, *new);
        }
    }
    if !remap.is_empty() || !orphaned.is_empty() {
        let bindings: Vec<(String, NodeId)> = merged.bindings().to_vec();
        merged.clear_bindings();
        for (name, target) in bindings {
            // Repoint first: a replaced node follows its import. Then
            // drop what is left pointing at an orphaned node — a
            // binding target is a root, so keeping it would ghost the
            // stale value back in (INF-MERGE-03 binding twin on the
            // Delete/rename path). A repointed target is an imported
            // node, never orphaned, so the drop cannot fire on it; a
            // live target is kept by the live-guard, as for annotations.
            let target = match remap.get(&target) {
                Some(new) if !live.contains(&target) => *new,
                _ => target,
            };
            if orphaned.contains(&target) && !live.contains(&target) {
                continue;
            }
            merged.bind(name, target);
        }
    }
    let mut kept: Vec<(NodeId, AnnotationKind)> = Vec::with_capacity(merged.annotations().len());
    for annotation in merged.annotations() {
        if orphaned.contains(&annotation.node) && !live.contains(&annotation.node) {
            continue;
        }
        if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
            if orphaned.contains(expr) && !live.contains(expr) {
                continue;
            }
        }
        kept.push((annotation.node, annotation.kind.clone()));
    }
    if kept.len() != merged.annotations().len() {
        merged.clear_annotations();
        for (node, kind) in kept {
            merged.annotate(node, kind);
        }
    }
}

/// Copy the reachable cone of `id` into `into`, returning the new root and
/// the number of nodes appended.
///
/// The cone is walked in post-order exactly as `subtree_fragment` walks
/// it (same `seen` set, same `MAX_MERGE_EDGES` check, same `NodeRef`
/// failures), but each node is materialised straight into `into`
/// instead of into a throwaway fragment: `shared` is the one
/// right-NodeId -> merged-NodeId map for the whole merge (R2-INF-MRG-06),
/// so a node an earlier `TakeRight` already imported is reused instead
/// of re-copied and a shared cone is imported once. `shared` is indexed
/// by right-node index and sized by `right.node_count()` in `merge()`;
/// `NodeId::NONE` means "not imported yet".
///
/// The returned count is the number of nodes this call APPENDED, not the
/// cone size: a second take of a shared cone appends 0, so the `imported`
/// budget charges only new nodes (D2). The remapped nodes are staged
/// before any of them is pushed, so a remap failure leaves the caller's
/// arena untouched — the fail-atomicity `merge_fragment` used to
/// provide. `subtree_fragment` is unchanged: it still builds the
/// comparison paths' fragments. The `merge_fragment` arena check
/// (`base + import <= 1 << 22`) the old path carried is vacuous for
/// merges — inputs are at most `MAX_MERGE_NODES` each and `imported`
/// is capped at the same, so the arena stays far below 4,194,304 —
/// and the output-ceiling check remains the exact backstop.
fn import_subtree(
    into: &mut InfinityModule,
    from: &InfinityModule,
    id: NodeId,
    shared: &mut [NodeId],
) -> Result<(NodeId, usize)> {
    debug_assert_eq!(shared.len(), from.node_count());
    let mut order: Vec<NodeId> = Vec::new();
    let mut seen: BTreeSet<NodeId> = BTreeSet::new();
    let mut stack = vec![(id, false)];
    let mut edges = 0usize;
    while let Some((node, expanded)) = stack.pop() {
        if expanded {
            order.push(node);
            continue;
        }
        if !seen.insert(node) {
            continue;
        }
        if from.get(node).is_none() {
            return Err(Error::NodeRef(node.0));
        }
        stack.push((node, true));
        let children = from.get(node).map(Inode::children).unwrap_or_default();
        edges = edges
            .checked_add(children.len())
            .filter(|total| *total <= MAX_MERGE_EDGES)
            .ok_or(Error::Limit {
                kind: "merge subtree edges",
                limit: MAX_MERGE_EDGES as u64,
            })?;
        for child in children {
            stack.push((child, false));
        }
    }
    // Stage the remapped nodes first: a child already has its merged id
    // in `mapped` — either an earlier take imported it, or it was staged
    // earlier in this walk (post-order puts every child before its
    // parent) — so a remap failure here fails before `into` is touched.
    // A cycle (already refused by `validate_structure` before any
    // import) still fails closed here: the back-edge child has no
    // mapped id yet.
    let mut mapped: Vec<NodeId> = shared.to_owned();
    let mut staged: Vec<(NodeId, Inode)> = Vec::new();
    let mut appended = 0usize;
    for old in order {
        if mapped[old.index()] != NodeId::NONE {
            continue;
        }
        let node = from.get(old).ok_or(Error::NodeRef(old.0))?;
        let remapped = crate::canonical::remap_node(node, &mapped)?;
        mapped[old.index()] = NodeId((into.node_count() + appended) as u32);
        staged.push((old, remapped));
        appended += 1;
    }
    for (old, node) in staged {
        let pushed = into.push(node);
        debug_assert_eq!(pushed, mapped[old.index()]);
        shared[old.index()] = pushed;
    }
    Ok((shared[id.index()], appended))
}

/// A module holding only the reachable cone of `id`.
///
/// Nodes are appended in post-order, so every child is mapped before its
/// parent is remapped. A shared child is materialised once, and a cycle (which
/// [`InfinityModule::validate_structure`] has already refused) fails closed on
/// the dangling remap instead of looping.
fn subtree_fragment(module: &InfinityModule, id: NodeId) -> Result<InfinityModule> {
    let mut mapped: Vec<NodeId> = vec![NodeId::NONE; module.node_count()];
    let mut order: Vec<NodeId> = Vec::new();
    let mut seen: BTreeSet<NodeId> = BTreeSet::new();
    let mut stack = vec![(id, false)];
    let mut edges = 0usize;
    while let Some((node, expanded)) = stack.pop() {
        if expanded {
            order.push(node);
            continue;
        }
        if !seen.insert(node) {
            continue;
        }
        if module.get(node).is_none() {
            return Err(Error::NodeRef(node.0));
        }
        stack.push((node, true));
        let children = module.get(node).map(Inode::children).unwrap_or_default();
        edges = edges
            .checked_add(children.len())
            .filter(|total| *total <= MAX_MERGE_EDGES)
            .ok_or(Error::Limit {
                kind: "merge subtree edges",
                limit: MAX_MERGE_EDGES as u64,
            })?;
        for child in children {
            stack.push((child, false));
        }
    }
    let mut fragment = InfinityModule::new();
    for old in order {
        let node = module.get(old).ok_or(Error::NodeRef(old.0))?;
        let remapped = crate::canonical::remap_node(node, &mapped)?;
        mapped[old.index()] = fragment.push(remapped);
    }
    fragment.set_root(Some(mapped[id.index()]));
    Ok(fragment)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ConflictSet {
    list: Vec<Conflict>,
    bytes: usize,
}

impl ConflictSet {
    fn len(&self) -> usize {
        self.list.len()
    }

    fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    fn push(&mut self, field: String, kind: ConflictKind) -> Result<()> {
        // INF-MERGE-06: check before charging. A failed push must not
        // consume path budget: the truncation it triggers still owes
        // the caller a parent conflict, and that push needs the bytes
        // this one did not spend.
        if self.bytes.saturating_add(field.len()) > MAX_CONFLICT_PATH_BYTES {
            return Err(Error::Limit {
                kind: "merge conflict paths",
                limit: MAX_CONFLICT_PATH_BYTES as u64,
            });
        }
        self.bytes = self.bytes.saturating_add(field.len());
        self.list.push(Conflict { field, kind });
        Ok(())
    }

    fn sort(&mut self) {
        self.list.sort_by(|a, b| a.field.cmp(&b.field));
    }

    fn into_vec(self) -> Vec<Conflict> {
        self.list
    }
}

/// Escape a field name so a dotted path is unambiguous.
///
/// Shared with `protobuf.rs`: annotation `subject_path` / `expr_path`
/// spellings use this same escaping, so they resolve through
/// `interop::resolve_path` (INF-PROTOBUF-01).
pub(crate) fn escape_field(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (index, character) in name.chars().enumerate() {
        match character {
            '\\' => out.push_str("\\\\"),
            '.' => out.push_str("\\."),
            '<' if index == 0 => out.push_str("\\<"),
            _ => out.push(character),
        }
    }
    out
}

/// Whether two nodes could head structurally equal cones (R2-INF-MRG-01):
/// the same variant, and for tables the same field-name set -- field order
/// may differ, as `remap_cone` already assumes. This is only a cheap
/// prefilter before the fragment comparison; it never decides a match on
/// its own.
fn same_shape_head(base_node: &Inode, left_node: &Inode) -> bool {
    if std::mem::discriminant(base_node) != std::mem::discriminant(left_node) {
        return false;
    }
    match (base_node, left_node) {
        (
            Inode::Table {
                fields: base_fields,
            },
            Inode::Table {
                fields: left_fields,
            },
        )
        | (
            Inode::SchemaTable {
                fields: base_fields,
                ..
            },
            Inode::SchemaTable {
                fields: left_fields,
                ..
            },
        ) => {
            if base_fields.len() != left_fields.len() {
                return false;
            }
            let mut base_names: Vec<&str> =
                base_fields.iter().map(|(name, _)| name.as_str()).collect();
            let mut left_names: Vec<&str> =
                left_fields.iter().map(|(name, _)| name.as_str()).collect();
            base_names.sort_unstable();
            left_names.sort_unstable();
            base_names == left_names
        }
        _ => true,
    }
}

fn field_map(fields: &[(String, NodeId)]) -> Result<BTreeMap<&str, NodeId>> {
    if fields.len() > MAX_MERGE_EDGES {
        return Err(Error::Limit {
            kind: "merge table width",
            limit: MAX_MERGE_EDGES as u64,
        });
    }
    Ok(fields
        .iter()
        .map(|(name, id)| (name.as_str(), *id))
        .collect())
}

/// The nodes one annotation names (R2-INF-MRG-01 round 3): its subject,
/// and its constraint expression when it has one. A survivor witness may
/// name the candidate through either.
fn annotation_anchors(annotation: &Annotation) -> [Option<NodeId>; 2] {
    let expr = match &annotation.kind {
        AnnotationKind::Constraint { expr, .. } => Some(*expr),
        _ => None,
    };
    [Some(annotation.node), expr]
}

fn binding_map(module: &InfinityModule) -> Result<BTreeMap<&str, NodeId>> {
    let bindings = module.bindings();
    if bindings.len() > MAX_MERGE_EDGES {
        return Err(Error::Limit {
            kind: "merge bindings",
            limit: MAX_MERGE_EDGES as u64,
        });
    }
    Ok(bindings
        .iter()
        .map(|(name, id)| (name.as_str(), *id))
        .collect())
}

/// The fields of a table node, keyed by name.
fn table_fields(module: &InfinityModule, id: NodeId) -> Result<Option<BTreeMap<&str, NodeId>>> {
    match module.get(id) {
        Some(Inode::Table { fields }) => field_map(fields).map(Some),
        _ => Ok(None),
    }
}

fn root_fields(module: &InfinityModule) -> Option<&[(String, NodeId)]> {
    let root = module.root()?;
    match module.get(root) {
        Some(Inode::Table { fields }) => Some(fields),
        _ => None,
    }
}

/// A deterministic rendering of provenance with every free text redacted.
fn provenance_key(
    module: &InfinityModule,
    hash_secrets: &[Vec<u8>],
    budget: &mut usize,
) -> Result<Option<String>> {
    let Some(provenance) = module.provenance() else {
        return Ok(None);
    };
    let secrets = crate::interop::secret_texts(module);
    // A budget shortfall propagates: substituting the marker made two distinct
    // provenance blocks compare equal, so the merge silently dropped one side
    // (audit AINF-002).
    let mut redact = |text: &str| crate::interop::redact_within(text, &secrets, budget);
    // A 32-byte secret can be copied into a hash field. A hash has no text to
    // redact, so a copy becomes the marker, exactly as the projections do.
    let hash_text = |hash: &[u8; 32]| -> String {
        if hash_secrets
            .iter()
            .any(|secret| !secret.is_empty() && secret.as_slice() == hash)
        {
            crate::canonical::SECRET_MARKER.to_string()
        } else {
            hex(hash)
        }
    };
    let mut out = String::new();
    for text in [
        provenance.producer.as_deref(),
        provenance.model.as_deref(),
        provenance.tool.as_deref(),
    ] {
        match text {
            Some(text) => {
                let text = redact(text)?;
                out.push_str(&format!("S{}:{};", text.len(), text));
            }
            None => out.push_str("N;"),
        }
    }
    out.push_str(&format!("t{};", provenance.timestamp_ms));
    match provenance.parent {
        Some(hash) => out.push_str(&format!("p{};", hash_text(&hash))),
        None => out.push_str("p-;"),
    }
    let mut entries: Vec<(String, String)> = provenance
        .entries
        .iter()
        .map(|entry| {
            let key = redact(&entry.key)?;
            let value = match &entry.value {
                crate::ir::ProvValue::Text(text) => format!("T{}", redact(text)?),
                crate::ir::ProvValue::Int(value) => format!("I{value}"),
                crate::ir::ProvValue::Flag(flag) => format!("F{flag}"),
                crate::ir::ProvValue::Hash(hash) => format!("H{}", hash_text(hash)),
            };
            Ok((key, value))
        })
        .collect::<Result<Vec<_>>>()?;
    entries.sort();
    for (key, value) in entries {
        out.push_str(&format!("K{}:{}={};", key.len(), key, value));
    }
    Ok(Some(out))
}

/// A deterministic rendering of the extension set with payloads redacted when
/// they are text, and hashed over their redacted bytes when they are not.
///
/// `None` means the set cannot be compared within the redaction budget: the
/// scan budget is exhausted, so the caller fails closed with a conflict.
/// (INF-MERGE-02 used to return `None` here for every non-UTF-8 payload next
/// to a secret, which made any such module unmergeable even for a no-op
/// merge; the binary arm below is what replaced that refusal.)
///
/// `Err` means the merge-bytes budget is exhausted: the no-secret arm
/// charges every payload byte it hashes to `MAX_MERGE_BYTES` through
/// `Ctx::charge_bytes` (R2-INF-MRG-07), and the charge propagates so the
/// merge refuses with `Limit { kind: "merge bytes" }` instead of paying
/// unbounded comparison work. The secret arms keep their existing
/// redaction-budget charge and their `None`-on-exhaustion shape.
fn extensions_key(
    module: &InfinityModule,
    budget: &mut usize,
    ctx: &Ctx,
) -> Result<Option<String>> {
    let secrets = crate::interop::secret_texts(module);
    // Borrowed entries, sorted by tag (R2-INF-MRG-07): `extensions()`
    // returns `&[(u64, Vec<u8>)]`, so the old `.to_vec()` deep-cloned
    // every payload before comparing a byte. Sorting references compares
    // the same set without copying a payload.
    let mut extensions: Vec<&(u64, Vec<u8>)> = module.extensions().iter().collect();
    extensions.sort_by_key(|entry| entry.0);
    let mut out = String::new();
    // Raw secret bytes, computed once and only when a payload is not UTF-8:
    // the text path works on the lossy `secret_texts`, which would never
    // match a non-UTF-8 secret against its own copy.
    let mut byte_secrets: Option<Vec<Vec<u8>>> = None;
    for (tag, payload) in extensions {
        out.push_str(&format!("{tag}:{}:", payload.len()));
        if secrets.is_empty() {
            // R2-INF-MRG-07: hash the payload instead of hex-encoding it.
            // The old arm rendered 2 bytes per payload byte purely to
            // compare it, charging nothing, so a 32 MiB extension cost
            // ~222 MiB of peak RSS. A `blake3::Hasher` fed the payload
            // streams it without materialising anything (the payload is
            // already held by the caller), and the key holds only the
            // 32-byte digest: `N:<hex(digest)>`. The `N:` domain is the
            // no-secret arm's own: the byte-secret arm below keeps `H:`
            // exclusively for secret-redacted digests, so a no-secret key
            // can never equal a redacted key (round 2: sharing `H:` let a
            // cross-arm equality depend on whether a guessed byte string
            // got redacted -- a one-bit secret-equality oracle per merge,
            // I-11 #5 class; see MRG-05). Key equality still means
            // `(tag, len, digest)` equality, and neither hash arm can be
            // mistaken for the `len:text` arm.
            // The no-secret arm holds no secrets by definition
            // (`secrets.is_empty()`), so hashing the raw payload is fine.
            // The hashed bytes are charged to the merge-bytes budget
            // before the hash runs, so an exhausted budget refuses
            // without doing the work.
            ctx.charge_bytes(payload.len())?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(payload);
            out.push_str(&format!("N:{}", hex(hasher.finalize().as_bytes())));
        } else {
            match std::str::from_utf8(payload) {
                Ok(text) => {
                    let Some(text) = crate::interop::redact_within(text, &secrets, budget).ok()
                    else {
                        return Ok(None);
                    };
                    out.push_str(&format!("{}:{}", text.len(), text));
                }
                Err(_) => {
                    // Not UTF-8 (INF-MERGE-02): redact at the byte level and
                    // hash the result. The hash is over the redacted bytes,
                    // so the key never holds secret material, and two payloads
                    // that differ only in secret bytes redact alike -- the
                    // same rule the text arm applies. `H:` keeps the hash arm
                    // unambiguous against the `len:text` arm above, and it is
                    // exclusive to this redacted arm: the no-secret arm uses
                    // `N:`, so a redacted key can never equal a raw one.
                    let raw_secrets =
                        byte_secrets.get_or_insert_with(|| crate::interop::secret_bytes(module));
                    let Some(redacted) =
                        crate::interop::redact_bytes_within(payload, raw_secrets, budget).ok()
                    else {
                        return Ok(None);
                    };
                    out.push_str(&format!("H:{}", hex(blake3::hash(&redacted).as_bytes())));
                }
            }
        }
        out.push(';');
    }
    Ok(Some(out))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InfinityModule, Inode, Provenance, SecretBytes};

    /// 32 bytes, so it can be copied into a provenance hash verbatim.
    const CANARY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

    /// A hash that copies a secret is replaced by the marker in the comparison
    /// key, exactly as every projection renders it. Without this, the key is a
    /// value comparison against secret bytes.
    #[test]
    fn a_provenance_hash_that_copies_a_secret_is_marked() {
        let mut module = InfinityModule::new();
        let value = module.push(Inode::Secret(SecretBytes::from(
            std::str::from_utf8(CANARY).expect("ascii"),
        )));
        module.set_root(Some(value));
        module.set_provenance(Some(Provenance {
            parent: Some(*CANARY),
            ..Provenance::default()
        }));

        let mut budget = MAX_MERGE_WORK;
        let key = provenance_key(&module, &[CANARY.to_vec()], &mut budget)
            .expect("key")
            .expect("provenance");
        assert!(key.contains(crate::canonical::SECRET_MARKER), "{key}");
        assert!(!key.contains(&hex(CANARY)), "{key}");

        // Without a matching secret the hash is ordinary data.
        let key = provenance_key(&module, &[], &mut budget)
            .expect("key")
            .expect("provenance");
        assert!(key.contains(&hex(CANARY)), "{key}");
    }
}
