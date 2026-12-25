//! Interoperability with the Active text language and with legacy consumers.
//!
//! Three surfaces live here:
//!
//! 1. **`active-core` bridge** (`from_active_core` / `to_active_core`): parse
//!    text Active with `active_core`, hand the IR to Infinity, and bring it
//!    back for evaluation. Blob identity and the bare `Blob` schema type
//!    convert 1:1 in both directions; constructs with no counterpart on
//!    the other side (OneOf schema types, array comprehensions, schema
//!    table metadata, semantic schema-field arguments Infinity cannot
//!    carry, secret material leaving Infinity) are reported as explicit
//!    errors instead of being silently degraded (ADR-0002).
//! 2. **Redacted projections** (`to_redacted_json`): human and legacy
//!    consumption. Secrets are replaced by the marker at every depth, and any
//!    plain string equal to a secret literal is redacted too, so a copy of a
//!    secret cannot leave through the projection. Both projections and the
//!    `active-core` bridge are lossy by design; the full loss table is the
//!    canonical one in the `to_redacted_json` documentation (INF-INTEROP-06).
//! 3. **Agent graph queries** (`why`, `impact`, `dependents`, `dependencies`,
//!    `secret_tainted_paths`): the binary form of the questions agents ask,
//!    answered with labels only — never values.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::error::{Error, Result};
use crate::ir::{
    AnnotationKind, Constraint, InfinityModule, Inode, InterpPart, NodeId, PatchOp, ProvEntry,
    ProvValue, Provenance, TypeSpec,
};
#[cfg(feature = "active-core")]
use crate::ir::{BinOp, SchemaFieldSpec, SemanticTag, UnOp};
use crate::layout::DecodeOpts;
use crate::unit::UnitTag;

/// Marker substituted for secret material in every projection.
///
/// Re-exported from [`crate::canonical`] so the marker and the replacement rule
/// have one definition.
pub use crate::canonical::SECRET_MARKER;

/// Every secret literal in a module, as text.
///
/// Crate-internal on purpose: secret bytes are structural, and a public
/// accessor that returns them would be an unlock API. Redaction helpers consume
/// this; callers outside the crate get only redacted projections.
pub(crate) fn secret_texts(module: &InfinityModule) -> Vec<String> {
    secret_literals(module)
        .into_iter()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .collect()
}

/// Every secret literal in a module, as raw bytes.
///
/// Crate-internal on purpose (see [`secret_texts`]): a byte-level surface must
/// compare against the real bytes, or a secret that is not valid UTF-8 would be
/// lossily converted and never match its own copy.
pub(crate) fn secret_bytes(module: &InfinityModule) -> Vec<Vec<u8>> {
    secret_literals(module)
}

/// The union of every secret literal, deduplicated, in one pass.
///
/// `Inode::Secret` nodes carry their bytes directly; a `SecretRef` contributes
/// every literal in its locator subtree (`Str`/`Ident`, and each interpolated
/// part, including inside a `Binary`/`Unary`/... expression). One shared visited
/// set and one set of outputs keep the walk linear in the graph: the previous
/// per-ref cache duplicated each literal per reference (measured 131 MB for
/// 1 000 refs of one 64 KiB literal) and allocated a visited vector per distinct
/// locator.
///
/// Set semantics are what every consumer uses (`contains`/`replace`/marker
/// checks), so a sorted, deduplicated vector is equivalent.
fn secret_literals(module: &InfinityModule) -> Vec<Vec<u8>> {
    let count = module.node_count();
    let mut visited = vec![false; count];
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut stack: Vec<NodeId> = Vec::new();
    for node in module.nodes() {
        match node {
            Inode::Secret(secret) => out.push(secret.expose().to_vec()),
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
            Inode::Str(text) | Inode::Ident(text) => out.push(text.as_bytes().to_vec()),
            Inode::Interpolate { parts } => {
                for part in parts {
                    if let crate::ir::InterpPart::Literal(text) = part {
                        out.push(text.as_bytes().to_vec());
                    }
                }
            }
            _ => {}
        }
        stack.extend(node.children());
    }
    out.sort();
    out.dedup();
    out
}

/// The nodes a `SecretRef` locator reaches, as a per-index set.
///
/// This is the same walk `secret_literals` uses, but it returns the node
/// ids instead of the texts: a projection redacts in memory first, and
/// these nodes are locator material, not public text. Redacting one would
/// destroy the locator the canonical encode then promotes (a locator
/// literal redacted to the marker would be promoted as a secret whose
/// text IS the marker), and replacing a `SecretRef` would orphan its
/// locator subtree -- the encode refuses unreachable nodes
/// (`infinity/node`), so the orphan must be pruned before it runs (see
/// `redact_module`). The projection redaction
/// (`Redactor::redact_for_projection`) skips them, so the encode that
/// follows still promotes them and the projection still sees the secret
/// nodes for taint.
fn locator_node_ids(module: &InfinityModule) -> Vec<bool> {
    let count = module.node_count();
    let mut kept = vec![false; count];
    let mut visited = vec![false; count];
    let mut stack: Vec<NodeId> = Vec::new();
    for node in module.nodes() {
        if let Inode::SecretRef { locator } = node {
            stack.push(*locator);
        }
    }
    while let Some(id) = stack.pop() {
        if id.index() >= count || visited[id.index()] {
            continue;
        }
        visited[id.index()] = true;
        kept[id.index()] = true;
        let Some(node) = module.get(id) else {
            continue;
        };
        stack.extend(node.children());
    }
    kept
}

/// Replace every occurrence of a secret in `text` with the marker.
///
/// The rule is unconditional, including for one- and two-byte secrets: a short
/// secret that survives inside a note would be stored in the canonical image and
/// then hidden only by the projections, so the copy has to go at the source.
/// It is the same implementation the canonicalizer uses, which is what makes a
/// second pass a fixpoint (see [`crate::canonical`]).
pub fn redact_text(text: &str, secrets: &[String]) -> String {
    crate::canonical::redact_text(text, secrets)
}

// ---------------------------------------------------------------------------
// active-core bridge
// ---------------------------------------------------------------------------

#[cfg(feature = "active-core")]
mod bridge {
    use super::*;
    use active_core::ir::{
        Annotation as CoreAnnotation, AnnotationKind as CoreAnnotationKind, Module as CoreModule,
        Node as CoreNode, Value as CoreValue,
    };
    use active_core::types::{
        ActiveType as CoreType, Constraint as CoreConstraint, Unit as CoreUnit,
    };

    /// Deepest reference chain the bridge will follow.
    const MAX_BRIDGE_DEPTH: u32 = 256;

    /// Verify a blob's materialised form at the bridge boundary, in
    /// either direction. A tainted blob never carries a payload in
    /// either IR. When a payload is present it must agree with the
    /// declared identity -- `size` is its length and `hash` is its
    /// Blake3 -- with the same refusals the codec raises at encode
    /// (`canonical.rs`): without this check a hand-built value whose
    /// payload does not match its hash/size would cross the bridge
    /// and only fail (or worse, be trusted by identity) later. A
    /// payload-less blob (tainted or detached) has nothing to verify
    /// and converts 1:1.
    fn check_blob_form(
        hash: &[u8; 32],
        size: u64,
        tainted: bool,
        payload: Option<&Vec<u8>>,
    ) -> Result<()> {
        if tainted && payload.is_some() {
            return Err(Error::Encode(
                "the active-core bridge does not carry a tainted blob with a payload",
            ));
        }
        if let Some(bytes) = payload {
            if bytes.len() as u64 != size {
                return Err(Error::Encode("blob payload length disagrees with size"));
            }
            if blake3::hash(bytes).as_bytes() != hash {
                return Err(Error::Encode("blob payload hash mismatch"));
            }
        }
        Ok(())
    }

    /// Convert a parsed `active-core` module into an Infinity module.
    pub fn from_active_core(module: &CoreModule) -> Result<InfinityModule> {
        // Fail-closed on the constructs Infinity cannot carry (R2-INF-IOP-05):
        // patch directives, profiles, the schema pointer and the schemas
        // map change the evaluated value (patches apply after profile merge;
        // the schema pointer drives validation), and `to_active_core`
        // cannot rebuild them because `InfinityModule` has nowhere to put
        // them. Silently dropping them used to bridge a module whose
        // `server.port` evaluated to 9090 natively and 1 through the bridge
        // while every call returned `Ok`. Refuse with the same `Encode`
        // the bridge already returns for secrets and other constructs
        // with no counterpart on the other side; the message names the
        // dropped construct so the refusal is diagnosable at the exact boundary where the
        // information is lost. Checked first, in the audit's order, before
        // any lowering: a module carrying more than one refused construct
        // reports the first.
        if !module.patches.is_empty() {
            return Err(Error::Encode(
                "the active-core bridge does not carry patch directives; keep the module in active-core",
            ));
        }
        if !module.profiles.is_empty() {
            return Err(Error::Encode(
                "the active-core bridge does not carry profiles; keep the module in active-core",
            ));
        }
        if module.schema.is_some() {
            return Err(Error::Encode(
                "the active-core bridge does not carry the schema pointer; keep the module in active-core",
            ));
        }
        if !module.schemas.is_empty() {
            return Err(Error::Encode(
                "the active-core bridge does not carry schemas; keep the module in active-core",
            ));
        }
        let mut out = InfinityModule::new();
        let mut map: HashMap<u32, NodeId> = HashMap::new();
        // A caller-built `CoreModule` is arbitrary input: a cycle or a very deep
        // reference chain used to recurse until the stack aborted. The guard
        // turns both into a refusal (cross-cutting pass 1, #7).
        let mut visiting: HashSet<u32> = HashSet::new();
        // Ids are allocated in arena order so the conversion is deterministic
        // and diagnostics that reference `n<id>` stay interpretable.
        for index in 0..module.arena.len() {
            let core_id = active_core::NodeId(index as u32);
            if module.get(core_id).is_none() {
                continue;
            }
            // A node already lowered as another node's child must not be
            // lowered again. The loop used to lower *every* arena node
            // unconditionally, so a parent-first arena (legal for a
            // caller-built `CoreModule`) pushed the child a second time and
            // `map.insert` below then pointed at the duplicate while the
            // parent kept referencing the first copy (INF-INTEROP-01).
            // `lower_ref` consults `map` before lowering; the loop did not.
            if map.contains_key(&core_id.0) {
                continue;
            }
            let node = lower_node(module, core_id, &mut out, &mut map, &mut visiting, 0)?;
            map.insert(core_id.0, node);
        }
        for (name, core_id) in &module.bindings {
            // A binding naming a node the arena never produced is caller
            // error, not a droppable detail: silently skipping it used to
            // bridge a module whose `ghost` binding simply vanished
            // (INF-INTEROP-02). Refuse with the same `EncodeDangling` the
            // annotation-`expr` path below already returns.
            let id = map
                .get(&core_id.0)
                .copied()
                .ok_or(Error::EncodeDangling(core_id.0))?;
            out.bind(name.clone(), id);
        }
        if let Some(root) = module.root {
            // Same refusal for the root: `set_root(None)` used to turn a
            // dangling root into a rootless module with no error.
            let root = map
                .get(&root.0)
                .copied()
                .ok_or(Error::EncodeDangling(root.0))?;
            out.set_root(Some(root));
        }
        let mut annotations: Vec<(NodeId, AnnotationKind)> = Vec::new();
        for (core_id, list) in &module.annotations {
            // Same refusal for an annotation keyed on an unmapped node:
            // `continue` used to drop the whole annotation list silently.
            let Some(node) = map.get(&core_id.0).copied() else {
                return Err(Error::EncodeDangling(core_id.0));
            };
            for annotation in list {
                let kind = match &annotation.kind {
                    CoreAnnotationKind::Intent(text) => AnnotationKind::Intent(text.clone()),
                    CoreAnnotationKind::Constraint { source, expr } => {
                        let expr = map
                            .get(&expr.0)
                            .copied()
                            .ok_or(Error::EncodeDangling(expr.0))?;
                        AnnotationKind::Constraint {
                            source: source.clone(),
                            expr,
                        }
                    }
                    CoreAnnotationKind::AiImmutable(flag) => AnnotationKind::AiImmutable(*flag),
                };
                annotations.push((node, kind));
            }
        }
        for (node, kind) in annotations {
            out.annotate(node, kind);
        }
        // Same ceiling as `prepare()` (INF-09): a `0` here used to mean
        // "no ceiling", so a deep active-core module lowered fine and then
        // produced an image the default decoder refused. Lowering now
        // refuses it first, with `infinity/depth`. (In practice the
        // bridge's own `MAX_BRIDGE_DEPTH` (256) trips first, so this is
        // defence-in-depth for the lowering path, not a new refusal.)
        out.validate_structure(u32::MAX as u64, crate::layout::Limits::default().max_depth)?;
        Ok(out)
    }

    fn lower_node(
        module: &CoreModule,
        id: active_core::NodeId,
        out: &mut InfinityModule,
        map: &mut HashMap<u32, NodeId>,
        visiting: &mut HashSet<u32>,
        depth: u32,
    ) -> Result<NodeId> {
        let node = module.get(id).ok_or(Error::EncodeDangling(id.0))?;
        // Literals lower recursively into composed nodes (arrays and tables are
        // node graphs in the canonical form).
        if let CoreNode::Literal(value) = node {
            return push_value(value, out, map, depth);
        }
        let lowered = match node {
            CoreNode::Literal(_) => unreachable!("handled before the match"),
            CoreNode::Env { name, default } => {
                let default = match default {
                    Some(default) => Some(lower_ref(module, *default, out, map, visiting, depth)?),
                    None => None,
                };
                Inode::Env {
                    name: name.clone(),
                    default,
                }
            }
            CoreNode::Secret { locator } => Inode::SecretRef {
                locator: lower_ref(module, *locator, out, map, visiting, depth)?,
            },
            CoreNode::Ref(target) => {
                Inode::Ref(lower_ref(module, *target, out, map, visiting, depth)?)
            }
            CoreNode::Ident(name) => Inode::Ident(name.clone()),
            CoreNode::Interpolate { parts } => Inode::Interpolate {
                parts: parts
                    .iter()
                    .map(|part| match part {
                        active_core::InterpPart::Literal(text) => {
                            Ok(InterpPart::Literal(text.clone()))
                        }
                        active_core::InterpPart::Expr(id) => Ok(InterpPart::Expr(lower_ref(
                            module, *id, out, map, visiting, depth,
                        )?)),
                    })
                    .collect::<Result<Vec<_>>>()?,
            },
            CoreNode::Binary { op, lhs, rhs } => Inode::Binary {
                op: lower_binop(*op),
                lhs: lower_ref(module, *lhs, out, map, visiting, depth)?,
                rhs: lower_ref(module, *rhs, out, map, visiting, depth)?,
            },
            CoreNode::Unary { op, expr } => Inode::Unary {
                op: lower_unop(*op),
                expr: lower_ref(module, *expr, out, map, visiting, depth)?,
            },
            CoreNode::Array { elements } => Inode::Array {
                elements: elements
                    .iter()
                    .map(|id| lower_ref(module, *id, out, map, visiting, depth))
                    .collect::<Result<Vec<_>>>()?,
            },
            CoreNode::Table { fields } => Inode::Table {
                fields: fields
                    .iter()
                    .map(|(name, id)| {
                        Ok((
                            name.clone(),
                            lower_ref(module, *id, out, map, visiting, depth)?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?,
            },
            CoreNode::Quantity { value, unit } => Inode::Quantity {
                value: lower_ref(module, *value, out, map, visiting, depth)?,
                unit: UnitTag::from(unit),
            },
            CoreNode::ApplyConstraint { target, constraint } => Inode::Constrained {
                target: lower_ref(module, *target, out, map, visiting, depth)?,
                constraint: lower_constraint(constraint)?,
            },
            CoreNode::PatchDirective { op } => Inode::Patch(match op {
                active_core::ir::PatchOp::Set { path, value } => PatchOp::Set {
                    path: path.clone(),
                    value: lower_ref(module, *value, out, map, visiting, depth)?,
                },
                active_core::ir::PatchOp::Remove { path } => PatchOp::Remove { path: path.clone() },
                active_core::ir::PatchOp::Rename { from, to } => PatchOp::Rename {
                    from: from.clone(),
                    to: to.clone(),
                },
            }),
            CoreNode::SchemaField { field } => {
                // Fail closed on the schema arguments `SchemaFieldSpec`
                // cannot carry whose loss would change validation or
                // compatibility semantics (format, requires, removed_in,
                // the Blob constraints, and OneOf branches): dropping
                // them silently would bridge a schema that validates
                // differently on the other side (R2-INF-IOP-05
                // precedent). `description` / `enum_descriptions` are
                // documentation only and are dropped, like provenance
                // in the loss table (INF-INTEROP-06).
                if let Some(message) = schema_field_refusal(field) {
                    return Err(Error::Encode(message));
                }
                Inode::SchemaField(SchemaFieldSpec {
                    typ: lower_type(&field.typ)?,
                    min: lower_opt(module, field.min, out, map, visiting, depth)?,
                    max: lower_opt(module, field.max, out, map, visiting, depth)?,
                    min_len: lower_opt(module, field.min_len, out, map, visiting, depth)?,
                    max_len: lower_opt(module, field.max_len, out, map, visiting, depth)?,
                    pattern: lower_opt(module, field.pattern, out, map, visiting, depth)?,
                    default: lower_opt(module, field.default, out, map, visiting, depth)?,
                    deprecated: field.deprecated.clone(),
                })
            }
            CoreNode::SchemaTable {
                fields,
                closed,
                meta,
                contracts,
            } => {
                // Schema evolution metadata (version / min_reader /
                // min_writer) and per-table contracts have no
                // `Inode::SchemaTable` storage, and dropping them would
                // silently widen who may read or enforce the schema.
                if meta.version.is_some() || meta.min_reader.is_some() || meta.min_writer.is_some()
                {
                    return Err(Error::Encode(
                        "the active-core bridge does not carry schema table metadata (version/min_reader/min_writer); keep the module in active-core",
                    ));
                }
                if !contracts.is_empty() {
                    return Err(Error::Encode(
                        "the active-core bridge does not carry per-table contracts; keep the module in active-core",
                    ));
                }
                Inode::SchemaTable {
                    fields: fields
                        .iter()
                        .map(|(name, id)| {
                            Ok((
                                name.clone(),
                                lower_ref(module, *id, out, map, visiting, depth)?,
                            ))
                        })
                        .collect::<Result<Vec<_>>>()?,
                    closed: *closed,
                }
            }
            CoreNode::SchemaArray { element } => Inode::SchemaArray {
                element: lower_ref(module, *element, out, map, visiting, depth)?,
            },
            CoreNode::ContentAddressed { media_type, data } => Inode::ContentAddressed {
                media_type: lower_ref(module, *media_type, out, map, visiting, depth)?,
                data: lower_ref(module, *data, out, map, visiting, depth)?,
            },
            CoreNode::Comprehension { .. } => {
                // A comprehension is authored form only: active-core's
                // desugar pass replaces it with materialised elements
                // before evaluation, and Infinity has no comprehension
                // node. Bridging the un-desugared form would change
                // the evaluated value, so refuse it by name.
                return Err(Error::Encode(
                    "the active-core bridge does not carry array comprehensions; desugar the module in active-core first",
                ));
            }
            CoreNode::Match { .. } => {
                return Err(Error::Encode(
                    "the active-core bridge does not carry exhaustive matches; keep the module in active-core",
                ));
            }
            // L-P63: clock.now has no Infinity representation.
            CoreNode::Clock => {
                return Err(Error::Encode(
                    "the active-core bridge does not carry clock.now; keep the module in active-core",
                ));
            }
            CoreNode::Semantic { tag, inner } => Inode::Semantic {
                tag: match tag {
                    active_core::ir::SemanticTag::Prompt => SemanticTag::Prompt,
                    active_core::ir::SemanticTag::Policy => SemanticTag::Policy,
                    active_core::ir::SemanticTag::Template => SemanticTag::Template,
                },
                inner: lower_ref(module, *inner, out, map, visiting, depth)?,
            },
        };
        let id = out.push(lowered);
        Ok(id)
    }

    /// Values lower into nodes; arrays and tables become composed nodes so the
    /// canonical form has a single representation for every shape.
    fn lower_value(value: &CoreValue) -> Result<Inode> {
        let node = match value {
            CoreValue::Null => Inode::Null,
            CoreValue::Bool(flag) => Inode::Bool(*flag),
            CoreValue::Int(number) => Inode::Int(*number),
            CoreValue::Float(number) => Inode::Float(*number),
            CoreValue::String(text) => Inode::Str(text.clone()),
            CoreValue::DurationMs(ms) => Inode::DurationMs(*ms),
            // L-P63: Active Infinity has no Instant value; refuse rather
            // than lossy-encode the epoch or drop the value.
            CoreValue::Instant(_) => {
                return Err(Error::Encode(
                    "the active-core bridge does not carry Instant values; keep the module in active-core",
                ));
            }
            // `Zeroizing<String>` scrubs the core copy on drop; copy the
            // bytes into `SecretBytes` (itself zeroizing) without an
            // intermediate plain `String` clone.
            CoreValue::Secret(text) => Inode::Secret(crate::ir::SecretBytes::from(text.as_str())),
            CoreValue::Blob {
                hash,
                size,
                tainted,
                media_type,
                payload,
            } => {
                // Refuse a hand-built core value whose blob form is
                // inconsistent (tainted with a payload, or a payload
                // disagreeing with its declared size/hash) rather
                // than bridging it into a module the codec would
                // reject.
                check_blob_form(hash, *size, *tainted, payload.as_ref())?;
                Inode::Blob {
                    hash: *hash,
                    size: *size,
                    tainted: *tainted,
                    media_type: media_type.clone(),
                    payload: payload.clone(),
                }
            }
            // Quantity, arrays and tables need child nodes and are handled in
            // `push_value`, which owns the recursion.
            CoreValue::Quantity(..) | CoreValue::Array(_) | CoreValue::Table(_) => {
                unreachable!("composed values are lowered by push_value")
            }
        };
        Ok(node)
    }

    fn push_value(
        value: &CoreValue,
        out: &mut InfinityModule,
        map: &mut HashMap<u32, NodeId>,
        depth: u32,
    ) -> Result<NodeId> {
        // A literal's own nesting is caller-controlled too: a 10k-deep array
        // aborted the stack before any reference walk ran (pass 2, #3).
        if depth >= MAX_BRIDGE_DEPTH {
            return Err(Error::Limit {
                kind: "bridge depth",
                limit: MAX_BRIDGE_DEPTH as u64,
            });
        }
        let _ = map;
        let node = match value {
            CoreValue::Quantity(amount, unit) => {
                let number = out.push(Inode::Float(*amount));
                Inode::Quantity {
                    value: number,
                    unit: UnitTag::from(unit),
                }
            }
            CoreValue::Array(items) => {
                let mut elements = Vec::with_capacity(items.len());
                for item in items {
                    elements.push(push_value(item, out, map, depth + 1)?);
                }
                Inode::Array { elements }
            }
            CoreValue::Table(entries) => {
                let mut fields = Vec::with_capacity(entries.len());
                for (name, item) in entries {
                    fields.push((name.clone(), push_value(item, out, map, depth + 1)?));
                }
                Inode::Table { fields }
            }
            other => lower_value(other)?,
        };
        Ok(out.push(node))
    }

    fn lower_ref(
        module: &CoreModule,
        id: active_core::NodeId,
        out: &mut InfinityModule,
        map: &mut HashMap<u32, NodeId>,
        visiting: &mut HashSet<u32>,
        depth: u32,
    ) -> Result<NodeId> {
        if let Some(mapped) = map.get(&id.0) {
            return Ok(*mapped);
        }
        if !visiting.insert(id.0) {
            return Err(Error::Cycle { node: id.0 });
        }
        if depth >= MAX_BRIDGE_DEPTH {
            return Err(Error::Limit {
                kind: "bridge depth",
                limit: MAX_BRIDGE_DEPTH as u64,
            });
        }
        let lowered = lower_node(module, id, out, map, visiting, depth + 1)?;
        visiting.remove(&id.0);
        map.insert(id.0, lowered);
        Ok(lowered)
    }

    fn lower_opt(
        module: &CoreModule,
        id: Option<active_core::NodeId>,
        out: &mut InfinityModule,
        map: &mut HashMap<u32, NodeId>,
        visiting: &mut HashSet<u32>,
        depth: u32,
    ) -> Result<Option<NodeId>> {
        match id {
            Some(id) => Ok(Some(lower_ref(module, id, out, map, visiting, depth)?)),
            None => Ok(None),
        }
    }

    fn lower_binop(op: active_core::ir::BinOp) -> BinOp {
        match op {
            active_core::ir::BinOp::Add => BinOp::Add,
            active_core::ir::BinOp::Sub => BinOp::Sub,
            active_core::ir::BinOp::Mul => BinOp::Mul,
            active_core::ir::BinOp::Div => BinOp::Div,
            active_core::ir::BinOp::Eq => BinOp::Eq,
            active_core::ir::BinOp::Ne => BinOp::Ne,
            active_core::ir::BinOp::Lt => BinOp::Lt,
            active_core::ir::BinOp::Le => BinOp::Le,
            active_core::ir::BinOp::Gt => BinOp::Gt,
            active_core::ir::BinOp::Ge => BinOp::Ge,
            active_core::ir::BinOp::And => BinOp::And,
            active_core::ir::BinOp::Or => BinOp::Or,
        }
    }

    fn lower_unop(op: active_core::ir::UnOp) -> UnOp {
        match op {
            active_core::ir::UnOp::Neg => UnOp::Neg,
            active_core::ir::UnOp::Not => UnOp::Not,
        }
    }

    fn lower_constraint(constraint: &CoreConstraint) -> Result<Constraint> {
        let converted = match constraint {
            CoreConstraint::MinMax { min, max } => Constraint::MinMax {
                min: *min,
                max: *max,
            },
            CoreConstraint::Enum(items) => Constraint::Enum(items.clone()),
            CoreConstraint::Pattern(pattern) => Constraint::Pattern(pattern.clone()),
            CoreConstraint::Odd => Constraint::Odd,
            CoreConstraint::Custom(text) => Constraint::Custom(text.clone()),
        };
        Ok(converted)
    }

    /// The refusal for a core `SchemaField` carrying a semantic argument
    /// `SchemaFieldSpec` cannot represent, naming the first such argument
    /// in declaration order. Documentation-only arguments (`description`,
    /// `enum_descriptions`) do not refuse; they are dropped as a
    /// documented loss.
    fn schema_field_refusal(field: &active_core::SchemaField) -> Option<&'static str> {
        if field.format.is_some() {
            Some("the active-core bridge does not carry schema field format; keep the module in active-core")
        } else if field.requires.is_some() {
            Some("the active-core bridge does not carry schema field requires; keep the module in active-core")
        } else if field.removed_in.is_some() {
            Some("the active-core bridge does not carry schema field removed_in; keep the module in active-core")
        } else if field.blob_media_type.is_some() {
            Some("the active-core bridge does not carry Blob media_type constraints; keep the module in active-core")
        } else if field.blob_max_size.is_some() {
            Some("the active-core bridge does not carry Blob max_size constraints; keep the module in active-core")
        } else if !field.one_of.is_empty() {
            Some("the active-core bridge does not carry OneOf schema types; keep the module in active-core")
        } else {
            None
        }
    }

    fn lower_type(typ: &CoreType) -> Result<TypeSpec> {
        let spec = match typ {
            CoreType::Null => TypeSpec::Null,
            CoreType::Bool => TypeSpec::Bool,
            CoreType::Int => TypeSpec::Int,
            CoreType::Float => TypeSpec::Float,
            CoreType::String => TypeSpec::String,
            CoreType::Duration => TypeSpec::Duration,
            // L-P63: Active Infinity has no Instant schema type.
            CoreType::Instant => {
                return Err(Error::Encode(
                    "the active-core bridge does not carry Instant schema types; keep the module in active-core",
                ));
            }
            CoreType::Bytes => TypeSpec::Bytes,
            CoreType::Table { closed } => TypeSpec::Table { closed: *closed },
            CoreType::Enum(items) => TypeSpec::Enum(items.clone()),
            CoreType::Secret => TypeSpec::Secret,
            CoreType::Any => TypeSpec::Any,
            // Infinity has carried a Blob schema type (code 11) since
            // before active-core grew one; the bare type converts 1:1.
            // Its media_type / max_size constraints live on the
            // SchemaField and are refused there, where they would be
            // lost.
            CoreType::Blob => TypeSpec::Blob,
            // OneOf branches live on `SchemaField.one_of` as schema
            // nodes; `TypeSpec` has no disjunction, and approximating
            // one branch (or `Any`) would change validation. Refuse.
            CoreType::OneOf => {
                return Err(Error::Encode(
                    "the active-core bridge does not carry OneOf schema types; keep the module in active-core",
                ));
            }
        };
        Ok(spec)
    }

    /// Convert an Infinity module back into an `active-core` module.
    ///
    /// Blob identity converts 1:1, but a secret has no structural form on
    /// the other side: a module that carries a secret node is refused with
    /// a stable error rather than exporting the plaintext, a tainted
    /// blob carrying a payload is refused as invalid in both IRs, and a
    /// materialised blob payload that disagrees with its declared size
    /// or hash is refused with the codec's own errors. A module
    /// that fails structural validation is refused with the validation error before any
    /// node lowers — including a named unit that spells a built-in name,
    /// which would otherwise lower to `CoreUnit::Custom` with the built-in
    /// spelling (INF-UNIT-03 §4.7).
    ///
    /// Loss table: the bridge is lossy beyond those refusals -- provenance
    /// and extensions are dropped entirely, annotation spans are zeroed and
    /// paths rewritten, the schema pointer is dropped. The full table is
    /// the canonical one in the `to_redacted_json` documentation
    /// (INF-INTEROP-06); this function points there instead of repeating
    /// it.
    pub fn to_active_core(module: &InfinityModule) -> Result<CoreModule> {
        // A hand-built module is arbitrary input: validate its structure
        // first, exactly as `prepare_projection` does — otherwise a named unit
        // spelling a built-in (`Named("seconds")`) would lower to
        // `CoreUnit::Custom("seconds")` with no tripwire (F1, INF-UNIT-03
        // §4.7). The same call also refuses every other structurally
        // invalid module instead of lowering it silently.
        module.validate_structure(u32::MAX as u64, crate::layout::Limits::default().max_depth)?;
        // `active-core` models a secret as a plain string. Lowering one would
        // hand the plaintext to every consumer of the bridge, so a
        // secret-bearing module stays in Infinity (ADR-0010).
        if module.has_secret() {
            return Err(Error::Encode(
                "the active-core bridge does not export secret material; keep the module in Infinity",
            ));
        }
        let mut out = CoreModule::new("infinity");
        for node in module.nodes() {
            out.add_node(convert_node(node)?);
        }
        // Rebuild the dependency graph exactly as `active-core` does.
        for (index, node) in module.nodes().iter().enumerate() {
            let dependent = active_core::NodeId(index as u32);
            for child in node.children() {
                out.add_edge(active_core::NodeId(child.0), dependent);
            }
        }
        for (name, id) in module.bindings() {
            out.bindings.insert(name.clone(), active_core::NodeId(id.0));
        }
        out.root = module.root().map(|id| active_core::NodeId(id.0));
        for annotation in module.annotations() {
            let core = CoreAnnotation {
                kind: convert_annotation(&annotation.kind)?,
                path: format!("node{}", annotation.node.0),
                span: active_core::diag::Span {
                    line: 0,
                    column: 0,
                    end_line: 0,
                    end_column: 0,
                },
            };
            out.annotations
                .entry(active_core::NodeId(annotation.node.0))
                .or_default()
                .push(core);
        }
        Ok(out)
    }

    fn convert_annotation(kind: &AnnotationKind) -> Result<CoreAnnotationKind> {
        Ok(match kind {
            AnnotationKind::Intent(text) => CoreAnnotationKind::Intent(text.clone()),
            AnnotationKind::Constraint { source, expr } => CoreAnnotationKind::Constraint {
                source: source.clone(),
                expr: active_core::NodeId(expr.0),
            },
            AnnotationKind::AiImmutable(flag) => CoreAnnotationKind::AiImmutable(*flag),
        })
    }

    fn convert_node(node: &Inode) -> Result<CoreNode> {
        let converted = match node {
            Inode::Null => CoreNode::Literal(CoreValue::Null),
            Inode::Bool(flag) => CoreNode::Literal(CoreValue::Bool(*flag)),
            Inode::Int(number) => CoreNode::Literal(CoreValue::Int(*number)),
            Inode::Float(number) => CoreNode::Literal(CoreValue::Float(*number)),
            Inode::Str(text) => CoreNode::Literal(CoreValue::String(text.clone())),
            Inode::DurationMs(ms) => CoreNode::Literal(CoreValue::DurationMs(*ms)),
            Inode::Quantity { value, unit } => CoreNode::Quantity {
                value: active_core::NodeId(value.0),
                unit: CoreUnit::from(unit),
            },
            Inode::Array { elements } => CoreNode::Array {
                elements: elements
                    .iter()
                    .map(|id| active_core::NodeId(id.0))
                    .collect(),
            },
            Inode::Table { fields } => CoreNode::Table {
                fields: fields
                    .iter()
                    .map(|(name, id)| (name.clone(), active_core::NodeId(id.0)))
                    .collect(),
            },
            Inode::Secret(_) => {
                // `active-core` models a secret as a plain string, so lowering
                // one would hand the plaintext to every consumer of the bridge
                // (INF-INTEROP-04). The `has_secret` gate in `to_active_core`
                // refuses secret-bearing modules first, so this arm is
                // unreachable today -- but it must refuse on its own if the
                // gate ever moves: defence in depth. Same message as the gate, so
                // the error is identical whichever tripwire fires.
                return Err(Error::Encode(
                    "the active-core bridge does not export secret material; keep the module in Infinity",
                ));
            }
            Inode::SecretRef { locator } => CoreNode::Secret {
                locator: active_core::NodeId(locator.0),
            },
            Inode::Ref(id) => CoreNode::Ref(active_core::NodeId(id.0)),
            Inode::Env { name, default } => CoreNode::Env {
                name: name.clone(),
                default: default.map(|id| active_core::NodeId(id.0)),
            },
            Inode::Ident(name) => CoreNode::Ident(name.clone()),
            Inode::Interpolate { parts } => CoreNode::Interpolate {
                parts: parts
                    .iter()
                    .map(|part| match part {
                        InterpPart::Literal(text) => active_core::InterpPart::Literal(text.clone()),
                        InterpPart::Expr(id) => {
                            active_core::InterpPart::Expr(active_core::NodeId(id.0))
                        }
                    })
                    .collect(),
            },
            Inode::Binary { op, lhs, rhs } => CoreNode::Binary {
                op: convert_binop(*op),
                lhs: active_core::NodeId(lhs.0),
                rhs: active_core::NodeId(rhs.0),
            },
            Inode::Unary { op, expr } => CoreNode::Unary {
                op: match op {
                    UnOp::Neg => active_core::ir::UnOp::Neg,
                    UnOp::Not => active_core::ir::UnOp::Not,
                },
                expr: active_core::NodeId(expr.0),
            },
            Inode::Constrained { target, constraint } => CoreNode::ApplyConstraint {
                target: active_core::NodeId(target.0),
                constraint: convert_constraint(constraint),
            },
            Inode::Patch(op) => CoreNode::PatchDirective {
                op: match op {
                    PatchOp::Set { path, value } => active_core::ir::PatchOp::Set {
                        path: path.clone(),
                        value: active_core::NodeId(value.0),
                    },
                    PatchOp::Remove { path } => {
                        active_core::ir::PatchOp::Remove { path: path.clone() }
                    }
                    PatchOp::Rename { from, to } => active_core::ir::PatchOp::Rename {
                        from: from.clone(),
                        to: to.clone(),
                    },
                },
            },
            Inode::SchemaField(spec) => CoreNode::SchemaField {
                field: active_core::SchemaField {
                    typ: convert_type(&spec.typ)?,
                    min: spec.min.map(|id| active_core::NodeId(id.0)),
                    max: spec.max.map(|id| active_core::NodeId(id.0)),
                    min_len: spec.min_len.map(|id| active_core::NodeId(id.0)),
                    max_len: spec.max_len.map(|id| active_core::NodeId(id.0)),
                    pattern: spec.pattern.map(|id| active_core::NodeId(id.0)),
                    default: spec.default.map(|id| active_core::NodeId(id.0)),
                    // `SchemaFieldSpec` carries none of these arguments;
                    // absent is exact, not an approximation. The reverse
                    // direction refuses a core field that carries the
                    // semantic ones (see `schema_field_refusal`).
                    format: None,
                    description: None,
                    enum_descriptions: None,
                    requires: None,
                    removed_in: None,
                    blob_media_type: None,
                    blob_max_size: None,
                    deprecated: spec.deprecated.clone(),
                    one_of: Vec::new(),
                    span: None,
                },
            },
            Inode::SchemaTable { fields, closed } => CoreNode::SchemaTable {
                fields: fields
                    .iter()
                    .map(|(name, id)| (name.clone(), active_core::NodeId(id.0)))
                    .collect(),
                closed: *closed,
                meta: active_core::SchemaMeta::default(),
                // L-P22: the wire schema carries no per-table contracts.
                contracts: Vec::new(),
            },
            Inode::SchemaArray { element } => CoreNode::SchemaArray {
                element: active_core::NodeId(element.0),
            },
            Inode::Semantic { tag, inner } => CoreNode::Semantic {
                tag: match tag {
                    SemanticTag::Prompt => active_core::ir::SemanticTag::Prompt,
                    SemanticTag::Policy => active_core::ir::SemanticTag::Policy,
                    SemanticTag::Template => active_core::ir::SemanticTag::Template,
                },
                inner: active_core::NodeId(inner.0),
            },
            Inode::ContentAddressed { media_type, data } => CoreNode::ContentAddressed {
                media_type: active_core::NodeId(media_type.0),
                data: active_core::NodeId(data.0),
            },
            Inode::Blob {
                hash,
                size,
                tainted,
                media_type,
                payload,
            } => {
                // Refuse a hand-built module whose blob form is
                // inconsistent (tainted with a payload, or a payload
                // disagreeing with its declared size/hash) rather
                // than handing core a value its own invariant forbids.
                // `validate_structure` has no `Inode::Blob` arm, so
                // this boundary is where the form is verified.
                check_blob_form(hash, *size, *tainted, payload.as_ref())?;
                CoreNode::Literal(CoreValue::Blob {
                    hash: *hash,
                    size: *size,
                    tainted: *tainted,
                    media_type: media_type.clone(),
                    payload: payload.clone(),
                })
            }
        };
        Ok(converted)
    }

    fn convert_binop(op: BinOp) -> active_core::ir::BinOp {
        match op {
            BinOp::Add => active_core::ir::BinOp::Add,
            BinOp::Sub => active_core::ir::BinOp::Sub,
            BinOp::Mul => active_core::ir::BinOp::Mul,
            BinOp::Div => active_core::ir::BinOp::Div,
            BinOp::Eq => active_core::ir::BinOp::Eq,
            BinOp::Ne => active_core::ir::BinOp::Ne,
            BinOp::Lt => active_core::ir::BinOp::Lt,
            BinOp::Le => active_core::ir::BinOp::Le,
            BinOp::Gt => active_core::ir::BinOp::Gt,
            BinOp::Ge => active_core::ir::BinOp::Ge,
            BinOp::And => active_core::ir::BinOp::And,
            BinOp::Or => active_core::ir::BinOp::Or,
        }
    }

    fn convert_constraint(constraint: &Constraint) -> CoreConstraint {
        match constraint {
            Constraint::MinMax { min, max } => CoreConstraint::MinMax {
                min: *min,
                max: *max,
            },
            Constraint::Enum(items) => CoreConstraint::Enum(items.clone()),
            Constraint::Pattern(pattern) => CoreConstraint::Pattern(pattern.clone()),
            Constraint::Odd => CoreConstraint::Odd,
            Constraint::Custom(text) => CoreConstraint::Custom(text.clone()),
        }
    }

    fn convert_type(typ: &TypeSpec) -> Result<CoreType> {
        let spec = match typ {
            TypeSpec::Null => CoreType::Null,
            TypeSpec::Bool => CoreType::Bool,
            TypeSpec::Int => CoreType::Int,
            TypeSpec::Float => CoreType::Float,
            TypeSpec::String => CoreType::String,
            TypeSpec::Duration => CoreType::Duration,
            TypeSpec::Bytes => CoreType::Bytes,
            TypeSpec::Table { closed } => CoreType::Table { closed: *closed },
            TypeSpec::Enum(items) => CoreType::Enum(items.clone()),
            TypeSpec::Secret => CoreType::Secret,
            TypeSpec::Any => CoreType::Any,
            // The bare Blob type converts 1:1; Infinity carries no
            // media_type / max_size constraint to fill in.
            TypeSpec::Blob => CoreType::Blob,
        };
        Ok(spec)
    }

    /// Evaluate a module with the Active engine, honoring a budget.
    pub fn evaluate(
        module: &InfinityModule,
        budget: active_core::Budget,
    ) -> Result<(active_core::Value, Vec<active_core::Diagnostic>)> {
        let core = to_active_core(module)?;
        let mut engine = active_core::Engine::new();
        engine.budget = budget;
        engine.evaluate(&core).map_err(|error| {
            // Keep the machine-readable Active class as the sub-code, and
            // carry the first diagnostic's position and message too
            // (INF-INTEROP-05): the bare code alone left an evaluation
            // failure undebuggable. The message can quote literal values
            // from the evaluated module, which is safe here because
            // `to_active_core` above refuses secret-bearing modules
            // before the engine runs, so no secret material can reach
            // the evaluator or its messages. A failure with no source
            // position (cycle, missing root, secret leak, global budget)
            // reports line 0, column 0 -- the documented "no position"
            // sentinel (parser lines are 1-based). Through this bridge
            // that is every failure today: lowering drops the parser's
            // node spans (`InfinityModule` carries no span store) and the
            // rebuilt `CoreModule` has an empty `node_spans` map, so
            // `EvalError::span()` is `None`. Real eval positions need
            // spans to survive the bridge (see the INF-INTEROP-05 record).
            //
            // `EvalError::span` already returns the first diagnostic's
            // span for `ValidationFailed`; only its message needs the
            // special case, because `Display` for that variant is the
            // bare "validation failed" with the diagnostics inside the
            // variant. That arm is unreachable through this bridge today
            // -- `to_active_core` drops the `Module::schema` pointer and
            // rewrites annotation paths to `node<N>` placeholders, so
            // neither schema nor constraint validation can fail here --
            // but it is the correct mapping if the bridge ever preserves
            // them, and the code map below already names their classes
            // (T002/T003/T004).
            let (line, column) = error
                .span()
                .map(|span| (span.line, span.column))
                .unwrap_or((0, 0));
            let message = match &error {
                active_core::EvalError::ValidationFailed { diagnostics } => diagnostics
                    .first()
                    .map(|diagnostic| diagnostic.message.clone())
                    .unwrap_or_else(|| error.to_string()),
                _ => error.to_string(),
            };
            Error::Evaluation {
                code: active_error_code(error.code()),
                line,
                column,
                message,
            }
        })
    }

    fn active_error_code(code: &str) -> &'static str {
        match code {
            "S001" => "active/S001-cycle",
            "S002" => "active/S002-missing-root",
            "S003" => "active/S003-missing-node",
            "T001" => "active/T001-type",
            // INF-INTEROP-05: these classes used to fall through to the
            // generic `active/eval-error`, discarding the diagnostic class
            // the same way the message was discarded. T002/T003/T004 are
            // the `ValidationFailed` classes (schema violation / enum
            // membership / missing required key, active-core 1.4.0
            // `validate.rs`); E019 is `PatchError`, S004 is `SecretLeak`.
            "T002" => "active/T002-schema",
            "T003" => "active/T003-schema-enum",
            "T004" => "active/T004-schema-missing",
            "E019" => "active/E019-patch",
            "E027" => "active/E027-profile",
            "E029" => "active/E029-parse-budget",
            "E047" => "active/E047-pure-refused",
            "E048" => "active/E048-sandbox-refused",
            "E049" => "active/E049-capability-denied",
            "E050" => "active/E050-expansion",
            "E051" => "active/E051-expansion",
            "E056" => "active/E056-clock-requires",
            "S004" => "active/S004-secret-leak",
            "T005" => "active/T005-schema-unexpected-key",
            "T006" => "active/T006-constraint",
            "B001" => "active/B001-blob-form",
            "B002" => "active/B002-blob-too-large",
            "B003" => "active/B003-blob-tainted-materialise",
            "B004" => "active/B004-blob-media-mismatch",
            "B005" => "active/B005-blob-no-payload",
            "X001" => "active/X001-node-budget",
            "X002" => "active/X002-wall-clock",
            "X003" => "active/X003-depth",
            "X004" => "active/X004-array-length",
            "X005" => "active/X005-keys",
            "X006" => "active/X006-value-size",
            _ => "active/eval-error",
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// INF-INTEROP-04: the `Secret` arm of `convert_node` must refuse
        /// on its own, past the `has_secret` gate. The gate in
        /// `to_active_core` refuses secret-bearing modules first, so this
        /// arm is unreachable through any public entry point today -- this
        /// test calls the lowering function directly, so a future refactor
        /// that moves or bypasses the gate cannot silently re-export secret
        /// plaintext into `active-core`, where a secret is a plain string.
        /// The arm reports exactly the gate's message, so the error is
        /// identical whichever tripwire fires.
        #[test]
        fn convert_node_refuses_a_secret_node() {
            let error = convert_node(&Inode::Secret(crate::ir::SecretBytes::from(
                "hunter2-canary-interop04",
            )))
            .expect_err("a secret node must be refused by the lowering arm itself");
            assert_eq!(error.code(), "infinity/encode", "{error}");
            assert_eq!(
                error.to_string(),
                "cannot encode module: the active-core bridge does not export secret material; keep the module in Infinity",
                "the arm must report exactly the gate's message, so the error is identical whichever tripwire fires"
            );
            assert!(
                !error.to_string().contains("hunter2-canary-interop04"),
                "the refusal must not carry the plaintext anywhere; got {error}"
            );
        }

        /// INF-INTEROP-05: the evaluator's code map must name every class
        /// `EvalError::code()` can produce. Before the fix the validation
        /// (T002/T003/T004), patch (E019) and secret-leak (S004) classes
        /// fell through to the generic `active/eval-error`, discarding
        /// the diagnostic class the same way the message was discarded.
        /// The established classes are pinned too, so a future
        /// active-core code cannot silently join the generic bucket.
        #[test]
        fn active_error_code_names_every_evaluator_class() {
            for (code, expected) in [
                ("S001", "active/S001-cycle"),
                ("S002", "active/S002-missing-root"),
                ("S003", "active/S003-missing-node"),
                ("T001", "active/T001-type"),
                ("T002", "active/T002-schema"),
                ("T003", "active/T003-schema-enum"),
                ("T004", "active/T004-schema-missing"),
                ("E019", "active/E019-patch"),
                ("E027", "active/E027-profile"),
                ("E029", "active/E029-parse-budget"),
                ("E047", "active/E047-pure-refused"),
                ("E048", "active/E048-sandbox-refused"),
                ("E049", "active/E049-capability-denied"),
                ("E050", "active/E050-expansion"),
                ("E051", "active/E051-expansion"),
                ("E056", "active/E056-clock-requires"),
                ("S004", "active/S004-secret-leak"),
                ("T005", "active/T005-schema-unexpected-key"),
                ("T006", "active/T006-constraint"),
                ("B001", "active/B001-blob-form"),
                ("B002", "active/B002-blob-too-large"),
                ("B003", "active/B003-blob-tainted-materialise"),
                ("B004", "active/B004-blob-media-mismatch"),
                ("B005", "active/B005-blob-no-payload"),
                ("X001", "active/X001-node-budget"),
                ("X002", "active/X002-wall-clock"),
                ("X003", "active/X003-depth"),
                ("X004", "active/X004-array-length"),
                ("X005", "active/X005-keys"),
                ("X006", "active/X006-value-size"),
            ] {
                assert_eq!(active_error_code(code), expected, "class {code}");
            }
            assert_eq!(
                active_error_code("Z999"),
                "active/eval-error",
                "an unknown future class still falls back to the generic code"
            );
        }
    }
}

#[cfg(feature = "active-core")]
pub use bridge::{evaluate, from_active_core, to_active_core};

// ---------------------------------------------------------------------------
// Shared redacted projection tree
// ---------------------------------------------------------------------------

/// Deepest graph the projection will follow, in edges from the projected
/// node (the projected node itself is depth 0).
///
/// This is the codec's ceiling, not a second one:
/// `Limits::default().max_depth` is 4096, and `prepare()` refuses anything
/// deeper before a projection ever sees it, so a projection ceiling below
/// 4096 refused legal modules (INF-INTEROP-08: a legal 300-deep module
/// could not be rendered as JSON or protobuf at all). The two ceilings
/// count differently -- the codec counts nodes from 1, the projection
/// counts edges from 0 -- so the deepest node of a legal module sits at
/// projection depth 4095, one inside this ceiling; a module past it is
/// refused by the codec first, with `infinity/depth`, and this check is
/// defense in depth for a hand-built module projected without encoding
/// (pinned by a unit test in this file).
///
/// The ceiling can match the codec only because the whole projection path
/// is iterative (INF-INTEROP-08): `build_projected`, `resolves_to_secret`,
/// `encode_value` and `projected_size` all run on explicit heap stacks,
/// the JSON projection writes text straight from the `Projected` tree
/// (`write_json`, no `serde_json::Value` tree to serialize or drop),
/// and dropping a `Projected` tree is iterative too -- so no step
/// recurses per level of module depth. The old recursive walk needed a
/// 256 ceiling because 600 nested tables overflowed the debug stack,
/// which aborts the process instead of refusing (cross-cutting pass 1, #4).
const PROJECTION_DEPTH: usize = 4096;

/// Maximum number of nodes a single projection may materialise.
///
/// A shared DAG expands to a tree when projected: a 3 KB module with a
/// diamond chain can demand gigabytes of JSON. This bound turns that
/// expansion into a fail-closed error instead of memory exhaustion.
pub const PROJECTION_NODE_BUDGET: usize = 100_000;

/// A redacted projection of a module's value tree.
///
/// Both the JSON and the Protobuf projection render this tree. Building it once
/// keeps the two from drifting, which matters because the redaction rules are
/// security invariants and every renderer has to reproduce them exactly.
#[derive(Debug, Clone, PartialEq)]
pub enum Projected {
    /// No value (a missing root or a dangling reference).
    Null,
    /// A boolean.
    Bool(bool),
    /// A signed integer.
    Int(i64),
    /// A double-precision float.
    Float(f64),
    /// Text with secret material already removed or replaced by the marker.
    Text(String),
    /// A duration in milliseconds.
    DurationMs(u64),
    /// A value with a unit: the inner value plus the unit's name.
    Quantity(Box<Projected>, String),
    /// Ordered list elements.
    Array(Vec<Projected>),
    /// A table, in canonical field order. Keys are already redacted.
    Record(Vec<(String, Projected)>),
    /// A blob by identity. Payloads are never projected.
    Blob {
        /// Blake3-256 of the payload.
        hash: [u8; 32],
        /// Payload size in bytes.
        size: u64,
        /// Media type, redacted when the blob is tainted.
        media_type: String,
        /// Whether the blob carries secret-derived bytes.
        tainted: bool,
    },
    /// An environment lookup, by name, with its fallback value when one
    /// exists. The default is the projected node it points at
    /// (INF-INTEROP-06): a default is a value, so it projects like any
    /// other value -- a secret default becomes the marker, an operator
    /// default its kind tag. `None` renders exactly as before.
    Env {
        /// The environment variable name, redacted like any label.
        name: String,
        /// The projected default, when the `Env` node carries one.
        default: Option<Box<Projected>>,
    },
    /// A node kind that has no data projection (an operator, a schema, a patch).
    Expr(&'static str),
}
impl Drop for Projected {
    fn drop(&mut self) {
        // Iterative teardown (INF-INTEROP-08): dropping a `Projected` tree
        // recurses once per level of depth in the default drop glue -- a
        // 4095-deep tree dropped on a small stack overflows it the same way
        // the old recursive walk did. The children are moved onto an
        // explicit heap stack and dropped one at a time instead. Each child
        // is dropped with its own children already moved out, so the
        // re-entrant `drop` call on it sees a childless node and returns at
        // once; a leaf returns without allocating at all. Drops have no
        // side effects here (strings and vectors just free memory), so the
        // order leaves are freed in is unobservable.
        fn take_children(node: &mut Projected, stack: &mut Vec<Projected>) {
            match node {
                Projected::Quantity(inner, _) => {
                    stack.push(*std::mem::replace(inner, Box::new(Projected::Null)));
                }
                Projected::Array(items) => stack.extend(std::mem::take(items)),
                Projected::Record(fields) => {
                    stack.extend(std::mem::take(fields).into_iter().map(|(_, value)| value));
                }
                Projected::Env { default, .. } => {
                    if let Some(default) = default.take() {
                        stack.push(*default);
                    }
                }
                _ => {}
            }
        }
        let mut stack = Vec::new();
        take_children(self, &mut stack);
        if stack.is_empty() {
            return;
        }
        while let Some(mut node) = stack.pop() {
            take_children(&mut node, &mut stack);
        }
    }
}

/// The shared preparation for one JSON projection: the canonical-redacted
/// module plus its secret tables and the ONE shared node/redaction/byte
/// budget for the whole projection.
///
/// `to_protobuf` keeps the same discipline on its side (one budget for the
/// root and every binding); the JSON envelope shares it across the root
/// value, every binding and every annotation, so a binding aliasing the
/// root's DAG cannot spend a second allowance (R2-INF-IOP-01).
#[cfg(feature = "json")]
struct PreparedProjection {
    canonical: InfinityModule,
    secrets: Vec<String>,
    hash_secrets: Vec<Vec<u8>>,
    placeholder: &'static str,
    budget: usize,
    redaction: usize,
    bytes: usize,
}

/// Canonicalize + validate + collect the secret tables for one projection.
///
/// This is the setup the root-only projection always did; the envelope
/// reuses it so the root, the bindings and the annotations cannot drift
/// apart (same canonical module, same secrets, same budgets).
#[cfg(feature = "json")]
fn prepare_projection(module: &InfinityModule) -> Result<PreparedProjection> {
    // Project the *canonical* module, exactly as the protobuf path does.
    // The module is redacted in memory first (R2-INF-CANON-02, Option A):
    // the canonical encode refuses a whole secret used as a structural
    // label, so encoding the original module first -- the old order --
    // can never succeed on one. The redaction keeps secret nodes and
    // their locator subtrees (`canonical_redacted`): the projection needs
    // the secret nodes for taint, and the encode needs the locators to
    // promote them out of the public string heap.
    let canonical = canonical_redacted(module)?;
    let module = &canonical;
    // Named, not literal: the same default ceiling `prepare()` enforces
    // (INF-09). The value is unchanged (4096).
    module.validate_structure(u32::MAX as u64, crate::layout::Limits::default().max_depth)?;
    let secrets = secret_texts(module);
    let hash_secrets = secret_bytes(module);
    let placeholder = hiding_placeholder(&secrets);
    Ok(PreparedProjection {
        canonical,
        secrets,
        hash_secrets,
        placeholder,
        budget: 0,
        redaction: PROJECTION_REDACTION_BUDGET,
        bytes: PROJECTION_BYTES,
    })
}

#[cfg(feature = "json")]
impl PreparedProjection {
    /// Project the module root (`Null` when there is none).
    fn root(&mut self) -> Result<Projected> {
        build_projected(
            &self.canonical,
            self.canonical.root(),
            &self.secrets,
            &self.hash_secrets,
            self.placeholder,
            0,
            &mut self.budget,
            &mut self.redaction,
            &mut self.bytes,
        )
    }

    /// Project one node with the shared tables and budgets.
    fn node(&mut self, id: NodeId) -> Result<Projected> {
        project_node_with(
            &self.canonical,
            id,
            &self.secrets,
            &self.hash_secrets,
            self.placeholder,
            &mut self.budget,
            &mut self.redaction,
            &mut self.bytes,
        )
    }
}

/// Project a module as the redacted JSON envelope (R2-INF-IOP-01).
///
/// The top-level object always carries the same four keys, in this order:
/// `value` (the projected root, JSON `null` when there is none),
/// `bindings` (projected bindings by redacted name, `{}` when there are
/// none), `annotations` (one object per annotation, `[]` when there are
/// none) and `provenance` (the projected provenance, JSON `null` when
/// there is none). Extensions are NOT carried (out of scope for the fix).
///
/// Redaction mirrors [`crate::protobuf::to_protobuf`] on the same
/// canonical-redacted module: bindings project through
/// [`project_node_with`] with the one shared budget, binding names redact
/// with [`redact_within`] (two names redacting to one key are refused,
/// same message as the protobuf projection), annotations mirror
/// `encode_annotation` (subject dotted path via
/// [`crate::protobuf::node_paths`]/[`crate::protobuf::node_path`], kind
/// text redacted whole-value), and provenance goes through the existing
/// [`provenance_json_for`] path. The path tables keep their own fresh
/// redaction budget, exactly as the protobuf projection does, so path
/// work can never starve the value projection's redaction.
#[cfg(feature = "json")]
pub(crate) fn project_envelope(module: &InfinityModule) -> Result<Projected> {
    let mut prepared = prepare_projection(module)?;
    let value = prepared.root()?;
    // Bindings, in canonical (sorted, redacted-name) order -- the same
    // determinism rule the root record applies to its fields. The names
    // are redacted against the shared budget, and two names redacting to
    // one key are refused rather than merged, exactly as the protobuf
    // projection refuses them. (In practice the canonical redaction has
    // already disambiguated such a pair with a `~2` suffix, so this is
    // defense-in-depth; see the checks log.)
    let bindings_in: Vec<(String, NodeId)> = prepared.canonical.bindings().to_vec();
    let mut bindings: Vec<(String, Projected)> = Vec::with_capacity(bindings_in.len());
    for (name, id) in &bindings_in {
        let projected = prepared.node(*id)?;
        let redacted = redact_within(name, &prepared.secrets, &mut prepared.redaction)?;
        bindings.push((redacted, projected));
    }
    bindings.sort_by(|a, b| a.0.cmp(&b.0));
    if bindings.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(Error::Encode("two binding names redact to the same key"));
    }
    // Annotations, in `module.annotations()` order, with subject paths
    // from the same tables the protobuf projection uses.
    let paths = crate::protobuf::node_paths(&prepared.canonical, &prepared.secrets);
    let annotations_in: Vec<crate::ir::Annotation> = prepared.canonical.annotations().to_vec();
    let mut annotations: Vec<Projected> = Vec::with_capacity(annotations_in.len());
    for annotation in &annotations_in {
        annotations.push(annotation_to_projected(
            annotation,
            &paths,
            &prepared.secrets,
            &mut prepared.redaction,
        )?);
    }
    // Provenance, through the existing `provenance_json_for` path. That
    // helper returns `None` both when the module has no provenance and
    // when a redacted-key collision refuses the projection; the absence
    // case is distinguished here, so a collision is a loud refusal
    // instead of a silent `null`.
    let provenance = match prepared.canonical.provenance() {
        None => Projected::Null,
        Some(_) => match provenance_json_for(&prepared.canonical) {
            Some(value) => value_to_projected(value),
            None => {
                return Err(Error::Encode("two provenance keys redact to the same key"));
            }
        },
    };
    Ok(Projected::Record(vec![
        ("value".to_string(), value),
        ("bindings".to_string(), Projected::Record(bindings)),
        ("annotations".to_string(), Projected::Array(annotations)),
        ("provenance".to_string(), provenance),
    ]))
}

/// One annotation as a JSON object (R2-INF-IOP-01), mirroring
/// `protobuf::encode_annotation`.
///
/// Shape: `{"node": <dotted path, or "@node[N]" when the subject has
/// none>, "kind": "intent", "text": <redacted>}` /
/// `{"node": ..., "kind": "constraint", "source": <redacted>, "expr": <node index>,
/// "expr_path": <dotted path, omitted when the expr has none>}` /
/// `{"node": ..., "kind": "ai_immutable", "flag": true|false}`.
/// The subject's dotted path is the protobuf path ("" is the module root);
/// the kind text redacts whole-value, so a secret-bearing text becomes the
/// marker instead of leaking in part.
#[cfg(feature = "json")]
fn annotation_to_projected(
    annotation: &crate::ir::Annotation,
    paths: &crate::protobuf::NodePaths,
    secrets: &[String],
    redaction: &mut usize,
) -> Result<Projected> {
    let node = match crate::protobuf::node_path(paths, annotation.node) {
        Some(path) => Projected::Text(path),
        None => Projected::Text(format!("@node[{}]", annotation.node.0)),
    };
    let mut fields = vec![("node".to_string(), node)];
    match &annotation.kind {
        AnnotationKind::Intent(text) => {
            fields.push(("kind".to_string(), Projected::Text("intent".to_string())));
            fields.push((
                "text".to_string(),
                Projected::Text(redacted_value_within(text, secrets, redaction)?),
            ));
        }
        AnnotationKind::Constraint { source, expr } => {
            fields.push((
                "kind".to_string(),
                Projected::Text("constraint".to_string()),
            ));
            fields.push((
                "source".to_string(),
                Projected::Text(redacted_value_within(source, secrets, redaction)?),
            ));
            fields.push(("expr".to_string(), Projected::Int(expr.index() as i64)));
            if let Some(path) = crate::protobuf::node_path(paths, *expr) {
                fields.push(("expr_path".to_string(), Projected::Text(path)));
            }
        }
        AnnotationKind::AiImmutable(flag) => {
            fields.push((
                "kind".to_string(),
                Projected::Text("ai_immutable".to_string()),
            ));
            fields.push(("flag".to_string(), Projected::Bool(*flag)));
        }
    }
    Ok(Projected::Record(fields))
}

/// Convert a `serde_json::Value` into a `Projected` tree (R2-INF-IOP-01).
///
/// The one exception to "no whole-tree `serde_json::Value`"
/// (INF-INTEROP-08): provenance already projects through
/// [`provenance_json_for`], which returns a `Value`, so the envelope
/// converts that value instead of rebuilding the provenance projection.
/// The conversion is iterative -- an explicit frame stack replaces
/// recursion, so a deep provenance value cannot overflow the stack the
/// way a recursive converter could. Numbers keep their JSON kind: an
/// integer that fits `i64` stays an integer, a larger unsigned integer
/// becomes a float (provenance timestamps are `u64` but fit in practice).
#[cfg(feature = "json")]
fn value_to_projected(value: serde_json::Value) -> Projected {
    enum Frame {
        Array {
            rest: Vec<serde_json::Value>,
            done: Vec<Projected>,
        },
        Object {
            rest: Vec<(String, serde_json::Value)>,
            key: Option<String>,
            done: Vec<(String, Projected)>,
        },
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut next: Option<serde_json::Value> = Some(value);
    let mut pending: Option<Projected> = None;
    loop {
        if let Some(current) = next.take() {
            match current {
                serde_json::Value::Array(items) => {
                    let mut rest = items;
                    rest.reverse();
                    stack.push(Frame::Array {
                        rest,
                        done: Vec::new(),
                    });
                }
                serde_json::Value::Object(map) => {
                    let mut rest: Vec<(String, serde_json::Value)> = map.into_iter().collect();
                    rest.reverse();
                    stack.push(Frame::Object {
                        rest,
                        key: None,
                        done: Vec::new(),
                    });
                }
                scalar => {
                    pending = Some(scalar_to_projected(scalar));
                }
            }
            continue;
        }
        let Some(frame) = stack.pop() else {
            return pending.expect("value_to_projected always produces one projection");
        };
        match frame {
            Frame::Array { mut rest, mut done } => {
                if let Some(value) = pending.take() {
                    done.push(value);
                }
                match rest.pop() {
                    Some(child) => {
                        stack.push(Frame::Array { rest, done });
                        next = Some(child);
                    }
                    None => pending = Some(Projected::Array(done)),
                }
            }
            Frame::Object {
                mut rest,
                mut key,
                mut done,
            } => {
                if let Some(value) = pending.take() {
                    let key = key
                        .take()
                        .expect("an Object frame with a pending child always holds its key");
                    done.push((key, value));
                }
                match rest.pop() {
                    Some((child_key, child)) => {
                        stack.push(Frame::Object {
                            rest,
                            key: Some(child_key),
                            done,
                        });
                        next = Some(child);
                    }
                    None => pending = Some(Projected::Record(done)),
                }
            }
        }
    }
}

/// One JSON scalar as a [`Projected`] leaf; composites are handled by
/// [`value_to_projected`]'s frame stack, never here.
#[cfg(feature = "json")]
fn scalar_to_projected(value: serde_json::Value) -> Projected {
    match value {
        serde_json::Value::Null => Projected::Null,
        serde_json::Value::Bool(flag) => Projected::Bool(flag),
        serde_json::Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                Projected::Int(int)
            } else if let Some(uint) = number.as_u64() {
                if uint <= i64::MAX as u64 {
                    Projected::Int(uint as i64)
                } else {
                    Projected::Float(uint as f64)
                }
            } else {
                Projected::Float(
                    number
                        .as_f64()
                        .expect("a JSON number is always representable as f64"),
                )
            }
        }
        serde_json::Value::String(text) => Projected::Text(text),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            unreachable!("composites never reach scalar_to_projected")
        }
    }
}

/// The module's secret literals, for a caller that projects many nodes.
pub(crate) fn secret_table(module: &InfinityModule) -> Vec<String> {
    secret_texts(module)
}

/// Project one node with an already-computed secret table.
#[allow(clippy::too_many_arguments)]
pub(crate) fn project_node_with(
    module: &InfinityModule,
    id: NodeId,
    secrets: &[String],
    hash_secrets: &[Vec<u8>],
    placeholder: &'static str,
    budget: &mut usize,
    redaction: &mut usize,
    bytes: &mut usize,
) -> Result<Projected> {
    build_projected(
        module,
        Some(id),
        secrets,
        hash_secrets,
        placeholder,
        0,
        budget,
        redaction,
        bytes,
    )
}

/// Scanned bytes one projection may spend redacting.
///
/// A per-string ceiling bounds one scan; a module with many strings would
/// otherwise multiply it, so every redaction in one projection draws from this
/// single budget.
pub(crate) const PROJECTION_REDACTION_BUDGET: usize = 256 << 20;

/// Scan budget for one non-projection export.
///
/// `provenance_lines`, `provenance_json_for`, `value_paths` and `intents` hand
/// text to logs and agents rather than a wire image, so they cannot refuse.
/// Past this budget every remaining value and key saturates to the hiding
/// placeholder: fail-closed, and the work is bounded by the budget itself.
pub(crate) const EXPORT_REDACTION_BUDGET: usize = 64 << 20;

/// Total dotted-path text one [`value_paths`] call may materialize.
///
/// A path is built per node and copies its parent's prefix, so an adversarial
/// deep table turns the map into quadratic text (a 924 KB image measured
/// 29.5 MB); at the permitted `max_depth` the same shape is tens of GB.
pub(crate) const MAX_EXPORT_PATH_BYTES: usize = 16 << 20;

/// Deepest dotted path [`value_paths`] builds before falling back to labels.
pub(crate) const MAX_EXPORT_PATH_DEPTH: usize = 64;

/// Charge one redaction against an export budget; `false` means it is spent.
fn charge_export(text: &str, secrets: &[String], budget: &mut usize) -> bool {
    let cost = crate::canonical::redaction_cost(text, secrets);
    if cost > *budget {
        *budget = 0;
        return false;
    }
    *budget -= cost;
    true
}

/// [`redacted_value`] charged to `budget`; `None` means the budget is spent.
///
/// The caller substitutes the placeholder once, computed per export rather than
/// per value: recomputing it here would scan the whole secret table for every
/// remaining value and undo the bound this budget exists to enforce.
fn redacted_value_capped(text: &str, secrets: &[String], budget: &mut usize) -> Option<String> {
    if !charge_export(text, secrets, budget) {
        return None;
    }
    Some(redacted_value(text, secrets))
}

/// [`redacted_key`] charged to `budget`; `None` means the budget is spent.
///
/// A key has no substitute that keeps its meaning, so the exports stop emitting
/// keys: a spent budget must never fabricate one.
fn redacted_key_capped(text: &str, secrets: &[String], budget: &mut usize) -> Option<String> {
    if !charge_export(text, secrets, budget) {
        return None;
    }
    Some(redacted_key(text, secrets))
}

/// Bytes of projected text one projection may materialize.
///
/// A DAG can reference one large string from many fields, so a node-count
/// budget alone lets the tree expand past memory before the visit budget trips.
const PROJECTION_BYTES: usize = 256 << 20;

fn charge_projection_bytes(budget: &mut usize, text: &str) -> Result<()> {
    *budget = budget.checked_sub(text.len()).ok_or(Error::Limit {
        kind: "projection bytes",
        limit: PROJECTION_BYTES as u64,
    })?;
    Ok(())
}

/// [`hiding_placeholder`] for a raw-byte table: the marker is unsafe when any
/// secret's text is a substring of it.
fn hiding_placeholder_text(secrets: &[Vec<u8>]) -> &'static str {
    let texts: Vec<String> = secrets
        .iter()
        .map(|secret| String::from_utf8_lossy(secret).into_owned())
        .collect();
    hiding_placeholder(&texts)
}

/// The text a projection substitutes for secret material.
///
/// [`SECRET_MARKER`] unless a secret is itself a substring of the marker: then
/// inserting the marker would publish that secret, and the only replacement
/// that never contains a secret is the empty string.
pub(crate) fn hiding_placeholder(secrets: &[String]) -> &'static str {
    if secrets
        .iter()
        .any(|secret| !secret.is_empty() && SECRET_MARKER.contains(secret.as_str()))
    {
        ""
    } else {
        SECRET_MARKER
    }
}

/// Redact free text for a projection, charging one shared scan budget.
///
/// When the marker is safe this is [`redact_text`]. When a secret occurs inside
/// the marker, insertions are replaced by deletions and the pass repeats until
/// the text is clean; a join that keeps recreating a secret collapses the whole
/// value to the empty string.
pub(crate) fn redact_within(text: &str, secrets: &[String], budget: &mut usize) -> Result<String> {
    let cost = crate::canonical::redaction_cost(text, secrets);
    if cost > *budget {
        return Err(Error::Limit {
            kind: "projection redaction scan bytes",
            limit: PROJECTION_REDACTION_BUDGET as u64,
        });
    }
    *budget -= cost;
    if hiding_placeholder(secrets) == SECRET_MARKER {
        return Ok(redact_text(text, secrets));
    }
    Ok(delete_secrets(text, secrets))
}

/// Redact secret bytes out of a raw payload, charging one shared scan budget.
///
/// Byte-level sibling of [`redact_within`]: a payload that is not UTF-8
/// cannot be redacted as text, so the secrets are replaced in the raw bytes
/// instead and the caller hashes the result (INF-MERGE-02). The hash of
/// redacted bytes never contains secret material, and two payloads that
/// differ only in secret bytes redact alike -- the same rule the UTF-8
/// branch applies with [`redact_text`]. The budget charge mirrors
/// [`crate::canonical::redaction_cost`] (one scan per secret, eight passes), and exhaustion
/// fails closed with the same limit error as [`redact_within`].
pub(crate) fn redact_bytes_within(
    payload: &[u8],
    secrets: &[Vec<u8>],
    budget: &mut usize,
) -> Result<Vec<u8>> {
    let cost = secrets
        .len()
        .saturating_mul(payload.len().max(1))
        .saturating_mul(8);
    if cost > *budget {
        return Err(Error::Limit {
            kind: "projection redaction scan bytes",
            limit: PROJECTION_REDACTION_BUDGET as u64,
        });
    }
    *budget -= cost;
    Ok(redact_bytes(payload, secrets))
}

/// Replace every occurrence of each secret in `payload` with the marker.
///
/// The loop mirrors [`crate::canonical::redact_text`]: longest first, then
/// lexicographic, so the result does not depend on the order of the secret
/// table; a replacement can join the bytes around it into a new secret, so a
/// pass repeats until the payload is clean (at most eight passes, then the
/// whole payload collapses to the marker). When the marker itself contains a
/// secret, no replacement is safe and a payload holding a secret collapses
/// to the empty string instead. The working buffer is zeroed on drop, like
/// the text path's, because it holds secret bytes until they are replaced.
fn redact_bytes(payload: &[u8], secrets: &[Vec<u8>]) -> Vec<u8> {
    let marker = hiding_placeholder_text(secrets);
    let mut out = zeroize::Zeroizing::new(payload.to_vec());
    for _ in 0..8 {
        let mut matched: Vec<&Vec<u8>> = secrets
            .iter()
            .filter(|secret| !secret.is_empty() && contains_bytes(&out, secret))
            .collect();
        if matched.is_empty() {
            return out.to_vec();
        }
        if marker.is_empty() {
            return Vec::new();
        }
        matched.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for secret in matched {
            out = zeroize::Zeroizing::new(replace_bytes(&out, secret, marker.as_bytes()));
        }
    }
    marker.as_bytes().to_vec()
}

/// Whether `needle` occurs anywhere in `haystack` (an empty needle never
/// matches: replacing it would be meaningless).
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Replace every non-overlapping occurrence of `needle` in `haystack` with
/// `replacement`, left to right -- the byte equivalent of `str::replace`.
fn replace_bytes(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    assert!(!needle.is_empty(), "replace_bytes: empty needle");
    let mut out = Vec::with_capacity(haystack.len());
    let mut rest = haystack;
    while let Some(pos) = rest
        .windows(needle.len())
        .position(|window| window == needle)
    {
        out.extend_from_slice(&rest[..pos]);
        out.extend_from_slice(replacement);
        rest = &rest[pos + needle.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// Remove every secret occurrence until the text is clean.
///
/// Used when [`SECRET_MARKER`] itself contains a secret and therefore cannot be
/// inserted. Deleting can join the text around it into a new secret, so the
/// pass repeats; a text that keeps recreating one collapses to empty.
fn delete_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for _ in 0..8 {
        let mut matched: Vec<&String> = secrets
            .iter()
            .filter(|secret| !secret.is_empty() && out.contains(secret.as_str()))
            .collect();
        if matched.is_empty() {
            return out;
        }
        matched.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        for secret in matched {
            out = out.replace(secret.as_str(), "");
        }
    }
    String::new()
}

/// Escape free text for the `key=value` line codec: a newline or an `=` in a
/// value would otherwise forge a field for a line-oriented consumer.
fn escape_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '=' => out.push_str("\\="),
            other => out.push(other),
        }
    }
    out
}

/// A value-position string: the whole text becomes the placeholder as soon as
/// it contains a secret literal.
pub(crate) fn redacted_value_within(
    text: &str,
    secrets: &[String],
    budget: &mut usize,
) -> Result<String> {
    let cost = crate::canonical::redaction_cost(text, secrets);
    if cost > *budget {
        return Err(Error::Limit {
            kind: "projection redaction scan bytes",
            limit: PROJECTION_REDACTION_BUDGET as u64,
        });
    }
    *budget -= cost;
    Ok(redacted_value(text, secrets))
}

/// A value-position string: the whole text becomes the marker as soon as it
/// contains a secret literal, so a partial copy cannot leak and a second pass is
/// a fixpoint.
pub(crate) fn redacted_value(text: &str, secrets: &[String]) -> String {
    if secrets
        .iter()
        .any(|secret| !secret.is_empty() && text.contains(secret.as_str()))
    {
        hiding_placeholder(secrets).to_string()
    } else {
        text.to_string()
    }
}

/// A redaction handle for one module's secret literals.
///
/// A cone, a restricted subtree or a projection derived from a module no longer
/// contains the secret node itself, so the redactor cannot rediscover the text
/// a copy must be compared against. The handle carries that text for the life of
/// the operation and exposes no accessor: only rewriting. `Debug` prints the
/// count.
pub struct Redactor {
    secrets: Vec<String>,
    /// The same literals as bytes: a binary surface (a hash, a payload) can
    /// copy a secret a text comparison never sees (pass 2, #4).
    raw: Vec<Vec<u8>>,
    placeholder: String,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Redactor")
            .field("secrets", &self.secrets.len())
            .finish()
    }
}

impl Redactor {
    /// Collect the secret literals a module names.
    pub fn for_module(module: &InfinityModule) -> Self {
        let secrets = secret_texts(module);
        let raw = secret_bytes(module);
        let placeholder = hiding_placeholder(&secrets).to_string();
        Self {
            secrets,
            raw,
            placeholder,
        }
    }

    /// True when the module names no secret, so redaction is a no-op.
    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    /// Rewrite `module` in place until no text carries a secret literal.
    ///
    /// Every secret node becomes [`SECRET_MARKER`]; a `Str`, `Ident`, `Env`
    /// name, table or schema field name, interpolated literal, blob media type,
    /// deprecation note, annotation text or provenance text that contains a
    /// secret becomes the marker whole (value position) or loses the occurrence
    /// (metadata prose), the same rule the projections apply.
    ///
    /// The node set is untouched, so an id resolved against the source module
    /// still names the same node. Two field or binding names that redact to
    /// the same key are disambiguated deterministically instead of refused
    /// (see `disambiguate_redacted_names`): the documented recovery must
    /// stay total over the sixth no-migration class.
    pub fn redact(&self, module: &mut InfinityModule) -> Result<()> {
        self.redact_with(module, false)
    }

    /// Redact `module` in place for a projection: like [`Self::redact`], except
    /// secret nodes and their locator subtrees are left untouched.
    ///
    /// A projection redacts in memory first (R2-INF-CANON-02, Option A) and
    /// then encodes, and the encode is what promotes `SecretRef` locators
    /// out of the public string heap -- so the locator material must still
    /// be there when it runs, and the projection itself needs the secret
    /// nodes: an interpolation that resolves to a secret collapses to the
    /// marker only while the secret node is there to taint it. Every other
    /// surface is redacted exactly as [`Self::redact`] redacts it, so no
    /// whole-secret heap string survives to the encode.
    pub fn redact_for_projection(&self, module: &mut InfinityModule) -> Result<()> {
        self.redact_with(module, true)
    }

    /// The shared redaction loop. With `keep_secrets` the secret nodes and
    /// their locator subtrees are skipped (see [`redact_for_projection`]);
    /// without it every secret node becomes the placeholder.
    fn redact_with(&self, module: &mut InfinityModule, keep_secrets: bool) -> Result<()> {
        let mut budget = PROJECTION_REDACTION_BUDGET;
        let locator_nodes = keep_secrets.then(|| locator_node_ids(module));
        for index in 0..module.node_count() {
            if locator_nodes.as_ref().is_some_and(|kept| kept[index]) {
                continue;
            }
            let id = NodeId(index as u32);
            let Some(node) = module.get(id) else {
                continue;
            };
            let replacement = match node {
                Inode::Secret(_) | Inode::SecretRef { .. } => {
                    // A projection keeps the secret node: the encode that
                    // follows promotes its locator, and the projection
                    // needs the node itself for taint. The image path
                    // replaces it with the placeholder instead.
                    if keep_secrets {
                        None
                    } else {
                        Some(Inode::Str(self.placeholder.clone()))
                    }
                }
                Inode::Str(text) => {
                    let redacted = redacted_value_within(text, &self.secrets, &mut budget)?;
                    (redacted != *text).then_some(Inode::Str(redacted))
                }
                Inode::Ident(text) => {
                    // A name is a label: the projection replaces occurrences,
                    // not the whole text, so the two must agree (pass 2, #8).
                    let redacted = redact_within(text, &self.secrets, &mut budget)?;
                    (redacted != *text).then_some(Inode::Ident(redacted))
                }
                // A custom unit name is text: a unit that copies a secret
                // must not survive the redaction (pass 2, #1). The redaction
                // must not land on a reserved built-in spelling either:
                // deleting a secret out of `Named("seconds*")` would
                // synthesise `Seconds`, and deleting one out of
                // `Named("EE")` would synthesise the empty name — either
                // way the redacted module would then fail `encode`, so
                // refuse here, fail-closed (F1, INF-UNIT-03 §4.7;
                // follow-up 2 F1 for the empty name). The check runs even
                // when nothing was redacted: a module that already carries
                // a reserved spelling must not redact into a module `encode`
                // refuses.
                Inode::Quantity {
                    value,
                    unit: UnitTag::Named(name),
                } => {
                    let redacted = redact_within(name, &self.secrets, &mut budget)?;
                    if UnitTag::is_unencodable_named_unit(&redacted) {
                        let message = if redacted.is_empty() {
                            "redacted unit name is empty"
                        } else {
                            "redacted unit name is a reserved built-in spelling"
                        };
                        return Err(Error::Encode(message));
                    }
                    (redacted != *name).then(|| Inode::Quantity {
                        value: *value,
                        unit: UnitTag::Named(redacted),
                    })
                }
                Inode::Env { name, default } => {
                    let redacted = redact_within(name, &self.secrets, &mut budget)?;
                    (redacted != *name).then(|| Inode::Env {
                        name: redacted,
                        default: *default,
                    })
                }
                Inode::Table { fields } => {
                    let (fields, changed) = redact_field_names(fields, &self.secrets, &mut budget)?;
                    changed.then_some(Inode::Table { fields })
                }
                Inode::SchemaTable { fields, closed } => {
                    let (fields, changed) = redact_field_names(fields, &self.secrets, &mut budget)?;
                    changed.then_some(Inode::SchemaTable {
                        fields,
                        closed: *closed,
                    })
                }
                Inode::Interpolate { parts } => {
                    let mut out = Vec::with_capacity(parts.len());
                    let mut changed = false;
                    for part in parts {
                        match part {
                            InterpPart::Literal(text) => {
                                let redacted =
                                    redacted_value_within(text, &self.secrets, &mut budget)?;
                                changed |= redacted != *text;
                                out.push(InterpPart::Literal(redacted));
                            }
                            other => out.push(other.clone()),
                        }
                    }
                    changed.then_some(Inode::Interpolate { parts: out })
                }
                Inode::SchemaField(spec) => {
                    let mut spec = spec.clone();
                    let mut changed = false;
                    if let Some(note) = &spec.deprecated {
                        let redacted = redact_within(note, &self.secrets, &mut budget)?;
                        changed |= redacted != *note;
                        spec.deprecated = Some(redacted);
                    }
                    changed |= self.redact_type(&mut spec.typ, &mut budget)?;
                    changed.then_some(Inode::SchemaField(spec))
                }
                Inode::Constrained { target, constraint } => {
                    let mut constraint = constraint.clone();
                    if self.redact_constraint(&mut constraint, &mut budget)? {
                        Some(Inode::Constrained {
                            target: *target,
                            constraint,
                        })
                    } else {
                        None
                    }
                }
                Inode::Patch(op) => {
                    let mut op = op.clone();
                    let changed = match &mut op {
                        PatchOp::Set { path, .. } => {
                            let redacted = redacted_value_within(path, &self.secrets, &mut budget)?;
                            let changed = redacted != *path;
                            *path = redacted;
                            changed
                        }
                        PatchOp::Remove { path } => {
                            let redacted = redacted_value_within(path, &self.secrets, &mut budget)?;
                            let changed = redacted != *path;
                            *path = redacted;
                            changed
                        }
                        PatchOp::Rename { from, to } => {
                            let redacted_from =
                                redacted_value_within(from, &self.secrets, &mut budget)?;
                            let redacted_to =
                                redacted_value_within(to, &self.secrets, &mut budget)?;
                            let changed = redacted_from != *from || redacted_to != *to;
                            *from = redacted_from;
                            *to = redacted_to;
                            changed
                        }
                    };
                    changed.then_some(Inode::Patch(op))
                }
                Inode::Blob {
                    hash,
                    size,
                    tainted,
                    media_type,
                    payload,
                } => {
                    let redacted = redacted_value_within(media_type, &self.secrets, &mut budget)?;
                    (redacted != *media_type).then(|| Inode::Blob {
                        hash: *hash,
                        size: *size,
                        tainted: *tainted,
                        media_type: redacted,
                        payload: payload.clone(),
                    })
                }
                _ => None,
            };
            if let Some(replacement) = replacement {
                *module.node_mut(id)? = replacement;
            }
        }
        self.redact_metadata(module, &mut budget)?;
        self.reject_binary_copies(module)?;
        redact_binding_names(module, &self.secrets, &mut budget)
    }

    /// Refuse a module whose binary surfaces copy a secret.
    ///
    /// The codec refuses these when the module still holds the secret node, but
    /// a cone built from a source whose secret lives outside it carries no
    /// secret node: the encode would then accept the copy (pass 2, #4).
    fn reject_binary_copies(&self, module: &InfinityModule) -> Result<()> {
        if self.raw.is_empty() {
            return Ok(());
        }
        let matches = |bytes: &[u8]| {
            self.raw
                .iter()
                .any(|secret| !secret.is_empty() && secret == bytes)
        };
        let carries = |payload: &[u8]| {
            self.raw.iter().any(|secret| {
                !secret.is_empty()
                    && secret.len() <= payload.len()
                    && payload.windows(secret.len()).any(|window| window == secret)
            })
        };
        for node in module.nodes() {
            if let Inode::Blob { hash, payload, .. } = node {
                if matches(hash) {
                    return Err(Error::Encode("blob hash equals a secret"));
                }
                if let Some(payload) = payload {
                    if carries(payload) {
                        return Err(Error::Encode("blob payload carries a secret literal"));
                    }
                }
            }
        }
        for (_, payload) in module.extensions() {
            if carries(payload) {
                return Err(Error::Encode("extension payload carries a secret literal"));
            }
        }
        Ok(())
    }

    /// Redact an enum type's members.
    fn redact_type(&self, typ: &mut TypeSpec, budget: &mut usize) -> Result<bool> {
        let TypeSpec::Enum(members) = typ else {
            return Ok(false);
        };
        let mut changed = false;
        for member in members.iter_mut() {
            let redacted = redacted_value_within(member, &self.secrets, budget)?;
            changed |= redacted != *member;
            *member = redacted;
        }
        Ok(changed)
    }

    /// Redact an enum, pattern or custom constraint.
    fn redact_constraint(&self, constraint: &mut Constraint, budget: &mut usize) -> Result<bool> {
        match constraint {
            Constraint::Enum(members) => {
                let mut changed = false;
                for member in members.iter_mut() {
                    let redacted = redacted_value_within(member, &self.secrets, budget)?;
                    changed |= redacted != *member;
                    *member = redacted;
                }
                Ok(changed)
            }
            Constraint::Pattern(text) | Constraint::Custom(text) => {
                let redacted = redacted_value_within(text, &self.secrets, budget)?;
                let changed = redacted != *text;
                *text = redacted;
                Ok(changed)
            }
            Constraint::MinMax { .. } | Constraint::Odd => Ok(false),
        }
    }

    /// Redact annotation and provenance prose.
    fn redact_metadata(&self, module: &mut InfinityModule, budget: &mut usize) -> Result<()> {
        let mut changed = false;
        let mut kept: Vec<(NodeId, AnnotationKind)> =
            Vec::with_capacity(module.annotations().len());
        for annotation in module.annotations() {
            let kind = match &annotation.kind {
                AnnotationKind::Intent(text) => {
                    let redacted = redact_within(text, &self.secrets, budget)?;
                    changed |= redacted != *text;
                    AnnotationKind::Intent(redacted)
                }
                AnnotationKind::Constraint { source, expr } => {
                    let redacted = redact_within(source, &self.secrets, budget)?;
                    changed |= redacted != *source;
                    AnnotationKind::Constraint {
                        source: redacted,
                        expr: *expr,
                    }
                }
                other => other.clone(),
            };
            kept.push((annotation.node, kind));
        }
        if changed {
            module.clear_annotations();
            for (node, kind) in kept {
                module.annotate(node, kind);
            }
        }

        let Some(mut provenance) = module.provenance().cloned() else {
            return Ok(());
        };
        let mut changed = false;
        for field in [
            &mut provenance.producer,
            &mut provenance.model,
            &mut provenance.tool,
        ] {
            if let Some(text) = field {
                let redacted = redact_within(text, &self.secrets, budget)?;
                changed |= redacted != *text;
                *field = Some(redacted);
            }
        }
        if let Some(parent) = provenance.parent {
            if self
                .raw
                .iter()
                .any(|secret| secret.len() == 32 && secret.as_slice() == parent)
            {
                provenance.parent = None;
                changed = true;
            }
        }
        let mut entries = Vec::with_capacity(provenance.entries.len());
        for mut entry in std::mem::take(&mut provenance.entries) {
            let redacted = redact_within(&entry.key, &self.secrets, budget)?;
            changed |= redacted != entry.key;
            entry.key = redacted;
            match &mut entry.value {
                ProvValue::Text(text) => {
                    let redacted = redact_within(text, &self.secrets, budget)?;
                    changed |= redacted != *text;
                    *text = redacted;
                }
                ProvValue::Hash(hash) => {
                    if self
                        .raw
                        .iter()
                        .any(|secret| secret.len() == 32 && secret.as_slice() == hash)
                    {
                        // A content address that copies a secret is the secret.
                        changed = true;
                        continue;
                    }
                }
                ProvValue::Int(_) | ProvValue::Flag(_) => {}
            }
            entries.push(entry);
        }
        provenance.entries = entries;
        if changed {
            module.set_provenance(Some(provenance));
        }
        Ok(())
    }
}

/// A copy of `module` in which no text carries secret material.
///
/// This is the projection rule applied to the image itself. The module is
/// redacted IN MEMORY FIRST and only then encoded (R2-INF-CANON-02,
/// Option A): the canonical encode refuses a whole secret used as a
/// structural label, so encoding first -- the old order -- can never
/// succeed on a module whose labels copy a secret. The redaction runs on
/// a clone, so the caller's module is untouched; the redacted clone is
/// then encoded (which still validates it and refuses a free-text or
/// binary copy that survives redaction) and decoded, so the result is
/// canonical. A module that carries no secret takes the same path with
/// the redaction skipped, so it is still canonicalised.
///
/// `redact_image` keeps working on legacy images this way: a legacy image
/// decodes to a module whose labels may copy a secret, and the in-memory
/// redaction removes those copies before the re-encode.
///
/// Replacing a `SecretRef` orphans its locator subtree, so the orphans
/// are pruned before the encode (which refuses unreachable nodes with
/// `infinity/node`): a `secret("literal")` module redacts instead of
/// failing, and a root-shared locator stays reachable, so the prune is a
/// no-op for it.
pub fn redact_module(module: &InfinityModule) -> Result<InfinityModule> {
    let mut redacted = module.clone();
    let redactor = Redactor::for_module(&redacted);
    if redacted.nodes().iter().any(|node| node.is_secret()) || !redactor.is_empty() {
        redactor.redact(&mut redacted)?;
        // R2-INF-CANON-02 rework 3 F1: the redaction replaces every
        // `SecretRef` with the placeholder, which orphans its locator
        // subtree -- and `encode` refuses unreachable nodes
        // (`infinity/node`, `drop_unreachable` is false by default).
        // Prune the orphans first: the subtree held locator material
        // only. Pruning (not `encode_with` with `drop_unreachable: true`)
        // keeps the encode's fail-closed check live for any other orphan.
        redacted.prune_unreachable()?;
    }
    let canonical = crate::encode(&redacted)?;
    crate::decode(&canonical)
}

/// [`redact_module`] over image bytes, returning image bytes.
///
/// There is no `streamed` flag anymore (R2-INF-LAY-02): bit 4 of the header
/// flags word is reserved, so a bit-4 image is refused by the header parse
/// inside the decode below. A secret-free canonical image is still returned
/// byte-identical by the re-encode.
pub fn redact_image(bytes: &[u8]) -> Result<Vec<u8>> {
    // R2-INF-CANON-02 rework 2 F2: decode leniently. A legacy image whose
    // labels copy a whole secret is non-canonical under 1.2, so the
    // canonical proof refuses it -- but the redaction below removes those
    // copies before the re-encode, which is the recovery path. The hash is
    // still verified (`verify_hash` stays on).
    let module = crate::decode_with(
        bytes,
        DecodeOpts {
            verify_canonical: false,
            ..Default::default()
        },
    )?;
    crate::encode(&redact_module(&module)?)
}

/// The canonical redacted module a projection starts from.
///
/// Redact in memory first, keeping secret nodes and their locator
/// subtrees (`Redactor::redact_for_projection`), then encode and decode:
/// the encode refuses a whole secret used as a structural label, so the
/// labels must be redacted before it runs -- but the projection needs
/// the secret nodes themselves (an interpolation that resolves to a
/// secret collapses to the marker only while the secret node is there
/// to taint it), and the encode needs the locators to promote them out
/// of the public string heap. The result is canonical, so a projection
/// can use it directly with no second encode.
///
/// Public because the protobuf envelope advertises this module's image
/// hash and length: a consumer -- and a test -- reproduces them by
/// encoding the module returned here. (This is NOT the fully-redacted
/// module `redact_module` returns: secret nodes are kept, so the image
/// still carries them; only its labels are redacted.)
pub fn canonical_redacted(module: &InfinityModule) -> Result<InfinityModule> {
    let mut redacted = module.clone();
    let redactor = Redactor::for_module(&redacted);
    redactor.redact_for_projection(&mut redacted)?;
    let image = crate::encode(&redacted)?;
    crate::decode(&image)
}

/// Disambiguate redacted names deterministically: the first occurrence
/// keeps its name; each later name that would collide with an earlier one
/// gains a `~2`, `~3`, ... suffix, skipping suffixes that are themselves
/// taken, so a literal `***SECRET***~2` field still lands somewhere
/// distinct. The order is the module's own field/binding order, so the
/// same module always redacts to the same names.
///
/// R2-INF-CANON-02 rework 3 F5: a legacy image can hold a secret-equal
/// label next to a literal `***SECRET***` label -- exactly the sixth
/// no-migration class -- and refusing the collision would make the
/// documented `redact_image` recovery fail on it. Renaming the later
/// occurrence keeps both fields and keeps the recovery total; the
/// redaction already renames labels, so a suffix is the same kind of
/// change, not a new one.
fn disambiguate_redacted_names(names: Vec<String>) -> Vec<String> {
    let mut used = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        if used.insert(name.clone()) {
            out.push(name);
            continue;
        }
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{name}~{suffix}");
            if used.insert(candidate.clone()) {
                out.push(candidate);
                break;
            }
            suffix += 1;
        }
    }
    out
}

/// Redact field names, disambiguating a collapse onto one key.
fn redact_field_names(
    fields: &[(String, NodeId)],
    secrets: &[String],
    budget: &mut usize,
) -> Result<(Vec<(String, NodeId)>, bool)> {
    let mut out = Vec::with_capacity(fields.len());
    let mut changed = false;
    for (name, id) in fields {
        let redacted = redact_within(name, secrets, budget)?;
        changed |= redacted != *name;
        out.push((redacted, *id));
    }
    if changed {
        let names = disambiguate_redacted_names(out.iter().map(|(name, _)| name.clone()).collect());
        for (slot, name) in out.iter_mut().zip(names) {
            slot.0 = name;
        }
    }
    Ok((out, changed))
}

/// Redact binding names, disambiguating a collapse onto one key.
fn redact_binding_names(
    module: &mut InfinityModule,
    secrets: &[String],
    budget: &mut usize,
) -> Result<()> {
    let mut out = Vec::with_capacity(module.bindings().len());
    let mut changed = false;
    for (name, id) in module.bindings() {
        let redacted = redact_within(name, secrets, budget)?;
        changed |= redacted != *name;
        out.push((redacted, *id));
    }
    if !changed {
        return Ok(());
    }
    let names = disambiguate_redacted_names(out.iter().map(|(name, _)| name.clone()).collect());
    module.clear_bindings();
    for ((_, id), name) in out.into_iter().zip(names) {
        module.bind(name, id);
    }
    Ok(())
}

/// One entry per key, first occurrence wins, in the module's order.
///
/// The encoder refuses duplicate provenance keys, so this only decides what a
/// projection shows for a hand-built module; all projections apply the same rule
/// so they cannot disagree about a malformed input.
pub(crate) fn first_entry_per_key(entries: &[ProvEntry]) -> Vec<&ProvEntry> {
    let mut seen = std::collections::HashSet::new();
    entries
        .iter()
        .filter(|entry| seen.insert(entry.key.as_str()))
        .collect()
}

/// A key-position string: every occurrence of every secret is replaced, so a
/// key that merely contains a copy of a secret does not leak it. Same rule as
/// [`redact_text`], including the marker-substring fixpoint.
pub(crate) fn redacted_key(text: &str, secrets: &[String]) -> String {
    if hiding_placeholder(secrets) == SECRET_MARKER {
        return redact_text(text, secrets);
    }
    delete_secrets(text, secrets)
}

/// Whether a node resolves to secret material, following `Ref` and `Semantic`.
///
/// Reference wrappers must be transparent for taint: an interpolated
/// `${ref_to_secret}` has to redact the whole string, not render it as `${}`.
///
/// Iterative (INF-INTEROP-08): the old recursion followed `Ref` /
/// `Semantic` / wrapper chains one frame per level, so a deep wrapper chain
/// inside an interpolation could overflow the stack the same way
/// `build_projected` did. A work stack of `(id, depth)` pairs replaces it.
/// The walk is a boolean OR over the wrapper closure, so it returns `true`
/// at the first secret and `false` when the stack empties; children are
/// pushed in reverse order so they are visited in the same order the
/// recursive version evaluated them (a `Binary` still short-circuits its
/// right side when the left is secret, and an `Interpolate` still stops at
/// its first secret part), and the shared node budget is charged per visit
/// exactly as before.
fn resolves_to_secret(
    module: &InfinityModule,
    id: NodeId,
    depth: usize,
    budget: &mut usize,
) -> Result<bool> {
    let mut stack = vec![(id, depth)];
    while let Some((id, depth)) = stack.pop() {
        *budget = budget.saturating_add(1);
        if *budget > PROJECTION_NODE_BUDGET {
            return Err(Error::Limit {
                kind: "projection node budget",
                limit: PROJECTION_NODE_BUDGET as u64,
            });
        }
        if depth > PROJECTION_DEPTH {
            // A pathological chain is treated as secret: fail closed.
            return Ok(true);
        }
        match module.get(id) {
            Some(Inode::Secret(_)) | Some(Inode::SecretRef { .. }) => return Ok(true),
            // Every wrapper that passes a value through is transparent for
            // taint: a secret reached through one of them must redact the
            // outer string, not print its shape.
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
                    if let crate::ir::InterpPart::Expr(inner) = part {
                        stack.push((*inner, depth + 1));
                    }
                }
            }
            Some(node) if node.is_secret() => return Ok(true),
            Some(_) | None => {}
        }
    }
    Ok(false)
}

/// One frame of the iterative projection walk (INF-INTEROP-08).
///
/// `build_projected` used to recurse once per level of module depth, so a
/// legal 300-deep module was refused at the 256 ceiling and a 600-deep one
/// overflowed the debug stack instead of being refused. The walk is now an
/// explicit heap stack. A `Node` frame is a node being projected; a
/// composite frame (`Quantity` / `Array` / `Table` / `Env`) is a parent
/// waiting for its children's projections. `pending` in `build_projected`
/// holds the one projection a finished child just produced, for its parent
/// to consume; `Ref` and `Semantic` push no frame, they pass their child's
/// projection straight through to their parent, exactly as the recursive
/// call returned it.
enum ProjectionFrame<'m> {
    /// A node to project, at this projection depth.
    Node { id: Option<NodeId>, depth: usize },
    /// A `Quantity` whose child is in flight. The unit is held unredacted:
    /// the recursive walk redacted it after the child (the child is the
    /// first field), and the charge order is preserved by redacting it at
    /// combine time, not here.
    Quantity { unit: &'m UnitTag },
    /// An `Array` in progress: `next` is the index of the next element to
    /// project, `items` the projections collected so far, in order.
    Array {
        elements: &'m [NodeId],
        next: usize,
        items: Vec<Projected>,
        depth: usize,
    },
    /// A `Table` in progress: `next` is the index of the next field to
    /// project, `key` the redacted key of the field in flight (redacted
    /// before its child is projected, exactly as the recursive walk did),
    /// `projected` the (key, projection) pairs collected so far.
    Table {
        fields: &'m [(String, NodeId)],
        next: usize,
        key: Option<String>,
        projected: Vec<(String, Projected)>,
        depth: usize,
    },
    /// An `Env` whose default is in flight; the name is already redacted.
    Env { name: String },
}

#[allow(clippy::too_many_arguments)]
fn build_projected<'m>(
    module: &'m InfinityModule,
    id: Option<NodeId>,
    secrets: &[String],
    hash_secrets: &[Vec<u8>],
    placeholder: &'static str,
    depth: usize,
    budget: &mut usize,
    redaction: &mut usize,
    bytes: &mut usize,
) -> Result<Projected> {
    // Iterative (INF-INTEROP-08): the explicit `ProjectionFrame` stack
    // replaces one call frame per level of module depth, so a legal
    // 4095-deep module projects instead of overflowing the debug stack.
    // The walk is a pre-order traversal identical to the recursive one:
    // a node is depth- and budget-checked when its `Node` frame is
    // processed, children are projected in field order, and the shared
    // redaction and byte budgets are charged in the same order -- a
    // `Table` key before its child, a `Quantity` unit after its child,
    // an `Env` name before its default -- so a budget exhaustion reports
    // the same limit the recursive walk reported. Any error aborts the
    // whole projection, exactly as `?` did in the recursive version.
    let mut stack: Vec<ProjectionFrame<'m>> = vec![ProjectionFrame::Node { id, depth }];
    let mut pending: Option<Projected> = None;
    while let Some(frame) = stack.pop() {
        match frame {
            ProjectionFrame::Node { id, depth } => {
                if depth > PROJECTION_DEPTH {
                    return Err(Error::Limit {
                        kind: "projection depth",
                        limit: PROJECTION_DEPTH as u64,
                    });
                }
                *budget += 1;
                if *budget > PROJECTION_NODE_BUDGET {
                    return Err(Error::Limit {
                        kind: "projection node budget",
                        limit: PROJECTION_NODE_BUDGET as u64,
                    });
                }
                let produced: Option<Projected> = match id.and_then(|id| module.get(id)) {
                    None => Some(Projected::Null),
                    Some(node) => match node {
                        Inode::Null => Some(Projected::Null),
                        Inode::Bool(flag) => Some(Projected::Bool(*flag)),
                        Inode::Int(number) => Some(Projected::Int(*number)),
                        Inode::Float(number) => Some(Projected::Float(*number)),
                        Inode::Str(text) => {
                            let text = redacted_value_within(text, secrets, redaction)?;
                            charge_projection_bytes(bytes, &text)?;
                            Some(Projected::Text(text))
                        }
                        Inode::Ident(text) => {
                            let text = redact_within(text, secrets, redaction)?;
                            charge_projection_bytes(bytes, &text)?;
                            Some(Projected::Text(text))
                        }
                        Inode::DurationMs(ms) => Some(Projected::DurationMs(*ms)),
                        Inode::Quantity { value, unit } => {
                            stack.push(ProjectionFrame::Quantity { unit });
                            stack.push(ProjectionFrame::Node {
                                id: Some(*value),
                                depth: depth + 1,
                            });
                            None
                        }
                        Inode::Array { elements } => {
                            stack.push(ProjectionFrame::Array {
                                elements: elements.as_slice(),
                                next: 0,
                                items: Vec::with_capacity(elements.len()),
                                depth,
                            });
                            None
                        }
                        Inode::Table { fields } => {
                            stack.push(ProjectionFrame::Table {
                                fields: fields.as_slice(),
                                next: 0,
                                key: None,
                                projected: Vec::with_capacity(fields.len()),
                                depth,
                            });
                            None
                        }
                        Inode::Secret(_) | Inode::SecretRef { .. } => {
                            Some(Projected::Text(placeholder.to_string()))
                        }
                        Inode::Ref(id) => {
                            stack.push(ProjectionFrame::Node {
                                id: Some(*id),
                                depth: depth + 1,
                            });
                            None
                        }
                        Inode::Env { name, default } => {
                            let name = redact_within(name, secrets, redaction)?;
                            charge_projection_bytes(bytes, &name)?;
                            // The default is a value, so it projects through
                            // the same walk as every other node
                            // (INF-INTEROP-06): the full redaction applies,
                            // and a secret default becomes the marker instead
                            // of rendering in plaintext. A default CAN be
                            // secret -- `Inode::Env.default` is an arbitrary
                            // node id with no kind check, and the suite
                            // itself builds an `Env` whose default is a
                            // `Secret` node. The walk shares the depth,
                            // node-budget and byte counters, so a default
                            // cannot spend a second allowance.
                            match default {
                                Some(id) => {
                                    stack.push(ProjectionFrame::Env { name });
                                    stack.push(ProjectionFrame::Node {
                                        id: Some(*id),
                                        depth: depth + 1,
                                    });
                                    None
                                }
                                None => Some(Projected::Env {
                                    name,
                                    default: None,
                                }),
                            }
                        }
                        Inode::Interpolate { parts } => {
                            let mut text = String::new();
                            let mut tainted = false;
                            for part in parts {
                                match part {
                                    InterpPart::Literal(literal) => text.push_str(literal),
                                    InterpPart::Expr(id) => {
                                        if resolves_to_secret(module, *id, 0, budget)? {
                                            tainted = true;
                                        } else {
                                            text.push_str("${}");
                                        }
                                    }
                                }
                            }
                            if tainted {
                                Some(Projected::Text(placeholder.to_string()))
                            } else {
                                let text = redacted_value_within(&text, secrets, redaction)?;
                                charge_projection_bytes(bytes, &text)?;
                                Some(Projected::Text(text))
                            }
                        }
                        Inode::Binary { .. }
                        | Inode::Unary { .. }
                        | Inode::Constrained { .. }
                        | Inode::Patch(_)
                        | Inode::SchemaField(_)
                        | Inode::SchemaTable { .. }
                        | Inode::SchemaArray { .. }
                        | Inode::ContentAddressed { .. } => Some(Projected::Expr(
                            crate::view::node_kind_name(node.kind_code()),
                        )),
                        Inode::Semantic { inner, .. } => {
                            stack.push(ProjectionFrame::Node {
                                id: Some(*inner),
                                depth: depth + 1,
                            });
                            None
                        }
                        Inode::Blob {
                            hash,
                            size,
                            tainted,
                            media_type,
                            ..
                        } => {
                            // A blob hash is published verbatim. A hash that
                            // copies a 32-byte secret would publish it, so
                            // the projection refuses a hand-built module the
                            // encoder would already have refused.
                            if hash_secrets
                                .iter()
                                .any(|secret| !secret.is_empty() && secret.as_slice() == hash)
                            {
                                return Err(Error::Encode("blob hash equals a secret"));
                            }
                            Some(Projected::Blob {
                                hash: *hash,
                                size: *size,
                                media_type: if *tainted {
                                    placeholder.to_string()
                                } else {
                                    let media_type = redact_within(media_type, secrets, redaction)?;
                                    charge_projection_bytes(bytes, &media_type)?;
                                    media_type
                                },
                                tainted: *tainted,
                            })
                        }
                    },
                };
                if let Some(value) = produced {
                    pending = Some(value);
                }
            }
            ProjectionFrame::Quantity { unit } => {
                let value = pending
                    .take()
                    .expect("a Quantity frame is only pushed with a child projection in flight");
                // The unit is redacted after the child, exactly as the
                // recursive walk did (the child is the first field).
                // A built-in unit is never redacted: the module stored no
                // text for it, so redacting its name would invent a
                // custom-looking unit (F2). A Named unit redacts like any
                // label — except onto a reserved built-in spelling or the
                // empty name: deleting a secret out of `Named("seconds*")`
                // would synthesise `Seconds`, and deleting one out of
                // `Named("EE")` would synthesise `""`, so the projection
                // refuses instead (F1, INF-UNIT-03 §4.7; follow-up 2 F1
                // for the empty name).
                let unit = if unit.is_builtin() {
                    unit.name().to_string()
                } else {
                    let redacted = redact_within(unit.name(), secrets, redaction)?;
                    if UnitTag::is_unencodable_named_unit(&redacted) {
                        let message = if redacted.is_empty() {
                            "redacted unit name is empty"
                        } else {
                            "redacted unit name is a reserved built-in spelling"
                        };
                        return Err(Error::Encode(message));
                    }
                    redacted
                };
                charge_projection_bytes(bytes, &unit)?;
                pending = Some(Projected::Quantity(Box::new(value), unit));
            }
            ProjectionFrame::Array {
                elements,
                mut next,
                mut items,
                depth,
            } => {
                if let Some(value) = pending.take() {
                    items.push(value);
                }
                if next < elements.len() {
                    let child = elements[next];
                    next += 1;
                    stack.push(ProjectionFrame::Array {
                        elements,
                        next,
                        items,
                        depth,
                    });
                    stack.push(ProjectionFrame::Node {
                        id: Some(child),
                        depth: depth + 1,
                    });
                } else {
                    pending = Some(Projected::Array(items));
                }
            }
            ProjectionFrame::Table {
                fields,
                mut next,
                mut key,
                mut projected,
                depth,
            } => {
                if let Some(value) = pending.take() {
                    let key = key
                        .take()
                        .expect("a Table frame with a pending child always holds its redacted key");
                    projected.push((key, value));
                }
                if next < fields.len() {
                    let (name, child) = &fields[next];
                    // The key is redacted (and charged) before its child
                    // is projected, exactly as the recursive walk did.
                    let redacted = redact_within(name, secrets, redaction)?;
                    charge_projection_bytes(bytes, &redacted)?;
                    next += 1;
                    stack.push(ProjectionFrame::Table {
                        fields,
                        next,
                        key: Some(redacted),
                        projected,
                        depth,
                    });
                    stack.push(ProjectionFrame::Node {
                        id: Some(*child),
                        depth: depth + 1,
                    });
                } else {
                    // A projection is deterministic over the module's
                    // *content*, not its in-memory order, so fields are
                    // emitted sorted by their redacted name. Two names
                    // that redact to the same key would make a JSON reader
                    // drop one silently.
                    projected.sort_by(|a, b| a.0.cmp(&b.0));
                    if projected.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                        return Err(Error::Encode("two field names redact to the same key"));
                    }
                    pending = Some(Projected::Record(projected));
                }
            }
            ProjectionFrame::Env { name } => {
                let default = pending.take().map(Box::new);
                pending = Some(Projected::Env { name, default });
            }
        }
    }
    Ok(pending.expect("the root Node frame always leaves one projection"))
}

// ---------------------------------------------------------------------------
// Redacted JSON projection
// ---------------------------------------------------------------------------

#[cfg(feature = "json")]
mod projection {
    use super::*;

    /// Serialize a module as redacted JSON.
    ///
    /// Properties that legacy consumers rely on and auditors check:
    /// - secrets (and strings equal to a secret literal) become [`SECRET_MARKER`];
    /// - blobs project their identity only (hash, size, media type, taint);
    /// - quantities project `{"value": n, "unit": "<name>"}`;
    /// - non-finite floats project as a tagged object (`{"$float": "NaN"}`;
    ///   `"Infinity"`, `"-Infinity"`), never as JSON `null`: a NaN used to
    ///   render as `null`, indistinguishable from a real null (INF-INTEROP-03);
    /// - annotations and provenance project as data, never as executable text.
    ///
    /// # Loss table (INF-INTEROP-06)
    ///
    /// Projections are lossy by design, and the loss is documented here
    /// rather than left for a consumer to discover: this table is the
    /// canonical copy. `to_protobuf` and `to_active_core` point here
    /// instead of repeating it, so the three surfaces cannot drift apart.
    /// `docs/spec/projection.md` states shapes; it does not restate this
    /// table.
    ///
    /// A loss is a silent change to what a consumer sees; a refusal is
    /// loud (an `Err`), and refusals are listed separately at the end.
    /// "Preserved" means the same value, not merely the same shape.
    ///
    /// ## The shared projected tree: JSON and Protobuf render the same tree
    ///
    /// Both renderers consume the `Projected` tree built by
    /// `build_projected`, so they cannot disagree about what is allowed
    /// to leave the process. Every row below applies to both, unless the
    /// row says otherwise.
    ///
    /// | Source | What the projection carries | What is lost |
    /// | --- | --- | --- |
    /// | `Secret` / `SecretRef` | the marker (`***SECRET***`) | the secret bytes, and the locator text: a `SecretRef` never projects its locator |
    /// | `Str` containing a secret literal | the marker, whole value | the string itself: a partial copy cannot leak, so the whole value goes |
    /// | `Str` otherwise | the text, verbatim | nothing |
    /// | `Ident` | the name, redacted per occurrence | a secret embedded in the name is replaced in place, so the name can change |
    /// | `Env` without a default | `{"$env": name}` / `Env{name}` | nothing; the name is redacted per occurrence like any label |
    /// | `Env` with a default | `{"$env": name, "default": <projected default>}` / `Env{name, default}` | nothing since INF-INTEROP-06: before it, the default was dropped silently. The default is a nested projected value, so a secret default becomes the marker and an operator default its kind tag |
    /// | `Binary`, `Unary`, `Constrained`, `Patch`, `SchemaField`, `SchemaTable`, `SchemaArray`, `ContentAddressed` | `{"$expr": "<kind>"}` / `Expr{kind}` | everything except the kind name: operators and operands, constraint bounds, patch ops, schema bounds / patterns / defaults / deprecation notes, blob media type and data |
    /// | `Semantic` | the inner value, projected | the tag (`Prompt` / `Policy` / `Template`): the wrapper is transparent |
    /// | `Ref` | the referenced value, projected | the indirection itself: a reference has no data of its own |
    /// | `Interpolate` | flattened text, `${}` where an expression part stood | the part structure: which expression each `${}` stood for. An interpolation that resolves to a secret renders as the marker, whole string |
    /// | `Blob` | identity only: hash, size, media type, taint | the payload, always. A tainted blob's media type becomes the marker |
    /// | `Quantity` | `{"value": v, "unit": "<name>"}` | nothing for a built-in unit: its name is never redacted, so it projects verbatim. A `Named` unit redacts like any label — and a redaction that would land on a reserved built-in spelling is refused, not emitted (see Refusals) |
    /// | `Float`, non-finite | JSON: `{"$float": "NaN"}` / `"Infinity"` / `"-Infinity"` (INF-INTEROP-03); Protobuf: the real IEEE double | JSON: the class only -- NaN payload bits are lost (the canonical form already normalises every NaN to one quiet NaN). Protobuf: nothing |
    /// | Table / record | fields in canonical (sorted, redacted-name) order | the in-memory field order. Two names that redact to one key are refused, not merged |
    /// | `DurationMs` | `{"ms": n}` | nothing |
    ///
    /// ## JSON only (`to_redacted_json` / `to_redacted_json_pretty`)
    ///
    /// | Source | What the projection carries | What is lost |
    /// | --- | --- | --- |
    /// | Envelope | `{"value": <root>, "bindings": {...}, "annotations": [...], "provenance": {...} | null}` — the root value plus bindings, annotations and provenance, redacted with the same rules as the Protobuf form (R2-INF-IOP-01); all four keys are always present (`value` is `null` with no root, `bindings` is `{}` with none, `annotations` is `[]` with none, `provenance` is `null` with none) | extensions, content hash and image size: a consumer that needs those reads the Protobuf form |
    /// | Data key starting with `$` | the key, escaped by doubling (`$env` becomes `$$env`) | the unescaped spelling: markers (`$env`, `$expr`, `$float`, `$active.blob`) are reserved, so data can never impersonate one |
    ///
    /// ## Protobuf only (`to_protobuf`)
    ///
    /// | Source | What the projection carries | What is lost |
    /// | --- | --- | --- |
    /// | Envelope | root, bindings, annotations, provenance, extensions, content hash, total size | nothing the module holds -- except the annotation path/span, which Infinity annotations do not carry in the first place |
    /// | `Env` default | `Env.default`, field 2, a nested `Value`; omitted when the `Env` has no default | nothing. The field is additive (spec §4.2: new fields take the next free number), so a reader built against the old schema skips it |
    /// | Record keys | names verbatim | nothing: the `$` escaping is JSON-only, the Protobuf form has no markers to impersonate |
    /// | Provenance entries | first entry per key | later entries sharing a key (same rule as `provenance_lines`) |
    ///
    /// ## The `active-core` bridge (`to_active_core`)
    ///
    /// | Source | What the bridge carries | What is lost |
    /// | --- | --- | --- |
    /// | Provenance | nothing | the whole provenance block: `active-core` 1.4.0 `Module` has no provenance field (verified against the 1.4.0 registry source), so there is nowhere to put it |
    /// | Extensions | nothing | every extension (tag and payload): `active-core` 1.4.0 `Module` has no extensions field |
    /// | `Module::schema` pointer and `schemas` map | nothing | the document schema: neither survives, so schema/constraint validation (T002/T003/T004) can never fail through `evaluate` |
    /// | Annotation spans | zeroed (`line 0, column 0`) | every diagnostic position: `InfinityModule` carries no span store, and the rebuilt `CoreModule` has an empty `node_spans` map |
    /// | Annotation paths | `node<N>` placeholders | the original dotted path |
    /// | `SchemaField` span | `None` | the span only; bounds, pattern and default convert |
    /// | Everything else (nodes, edges, bindings, root, annotation kinds) | converted 1:1 | nothing -- including the `Env` default, which converts (`CoreNode::Env { default }`) |
    ///
    /// The reverse direction is lossy too: `from_active_core` reads only
    /// the arena, bindings, root and annotations, so a `CoreModule`'s
    /// diagnostics, source name and style, spans, files, healing, trivia,
    /// includes and `depends_on` never reach Infinity. Patches, profiles,
    /// the schema pointer and the schemas map are not lost silently: a
    /// module carrying any of them is refused outright (R2-INF-IOP-05),
    /// because dropping them would change the evaluated value while
    /// every call returned `Ok`.
    ///
    /// ## Refusals, not losses
    ///
    /// These are loud errors, never silent drops: a secret-bearing module
    /// is refused by `to_active_core` (`active-core` models a secret as a
    /// plain string); a tainted `Blob` carrying a payload is refused in
    /// both directions (invalid in both IRs); a `CoreModule` carrying a
    /// OneOf schema type, an array comprehension, schema table metadata,
    /// or a semantic schema-field argument Infinity cannot carry
    /// (`format`, `requires`, `removed_in`, Blob `media_type`/`max_size`)
    /// is refused by `from_active_core`, while documentation-only
    /// `description` / `enum_descriptions` arguments are dropped; a
    /// `CoreModule` carrying `clock.now` (`Node::Clock`), an `Instant`
    /// value or an `Instant` schema type is refused by `from_active_core`
    /// (Active Infinity has no Instant value or type and cannot represent
    /// the clock); a `CoreModule` carrying
    /// patch directives, profiles, the schema pointer or a non-empty
    /// schemas map is refused by `from_active_core` (R2-INF-IOP-05:
    /// Infinity has nowhere to carry them, and dropping them would change
    /// the evaluated value); a module whose opaque
    /// extension payload contains a secret literal is refused by
    /// `to_protobuf`; a projection deeper than 4096 edges, past the
    /// 100 000-visit node budget, or with two names redacting to one key
    /// is refused rather than truncated. A projection or redaction whose
    /// unit name redacts onto a reserved built-in spelling is refused
    /// rather than emitting the built-in spelling (INF-UNIT-03 §4.7; a
    /// `Named` unit that copies a secret deletes the secret's occurrences,
    /// so `Named("seconds*")` plus a `"*"` secret would otherwise project
    /// as the built-in `Seconds`). A module whose named unit already spells
    /// a built-in is refused by `to_active_core` at its structural gate,
    /// and by the projections at `encode`. A protobuf projection whose
    /// encoder work exceeds 64 MiB (`MAX_PROTOBUF_WORK`) is refused too:
    /// the encoder copies each nested message into its parent, so the
    /// work grows with the square of the depth -- a single-field
    /// Record chain renders to depth 1914 and trips at 1915 (measured
    /// INF-INTEROP-08; the JSON projection has no such ceiling). The
    /// streaming encoder that would remove the quadratic cost is a
    /// recorded follow-up, not this fix.
    ///
    /// # Example
    ///
    /// An `Env` with a default renders the default as a nested projected
    /// value; without one the `Env` object has no `default` key. Either way
    /// the `Env` object is the envelope's `value` (R2-INF-IOP-01):
    ///
    /// ```
    /// use active_infinity::{InfinityModule, Inode};
    /// use active_infinity::interop::to_redacted_json;
    ///
    /// let mut module = InfinityModule::new();
    /// let default = module.push(Inode::Str("/home/dave".into()));
    /// let env = module.push(Inode::Env {
    ///     name: "HOME".into(),
    ///     default: Some(default),
    /// });
    /// module.set_root(Some(env));
    /// assert_eq!(
    ///     to_redacted_json(&module).unwrap(),
    ///     r#"{"value":{"$env":"HOME","default":"/home/dave"},"bindings":{},"annotations":[],"provenance":null}"#
    /// );
    ///
    /// let mut plain = InfinityModule::new();
    /// let env = plain.push(Inode::Env {
    ///     name: "HOME".into(),
    ///     default: None,
    /// });
    /// plain.set_root(Some(env));
    /// assert_eq!(
    ///     to_redacted_json(&plain).unwrap(),
    ///     r#"{"value":{"$env":"HOME"},"bindings":{},"annotations":[],"provenance":null}"#
    /// );
    /// ```
    pub fn to_redacted_json(module: &InfinityModule) -> Result<String> {
        let mut out = String::new();
        write_json(&project_envelope(module)?, false, &mut out);
        Ok(out)
    }

    /// Pretty-printed form of [`to_redacted_json`].
    pub fn to_redacted_json_pretty(module: &InfinityModule) -> Result<String> {
        let mut out = String::new();
        write_json(&project_envelope(module)?, true, &mut out);
        Ok(out)
    }

    /// Every secret literal in the module, as text, for the redaction helpers.
    ///
    /// Crate-internal: a public plaintext accessor would defeat structural
    /// secrets. Callers outside the crate use the redacted projections.
    pub(crate) fn secret_literals(module: &InfinityModule) -> Vec<String> {
        secret_texts(module)
    }

    /// Write a projected value as JSON text.
    ///
    /// Iterative (INF-INTEROP-08): this replaces `to_serde`, which built a
    /// `serde_json::Value` tree. The tree itself was built iteratively, but
    /// serializing it (`serde_json::to_string`) and dropping it both recurse
    /// once per level of depth -- a 4095-deep projection aborted the debug
    /// test process with `STATUS_STACK_OVERFLOW` on the 2 MiB test-thread
    /// stack, while the protobuf path (the same `Projected` tree, iterative
    /// encode) refused cleanly on its work budget instead of aborting.
    /// Writing text straight from the `Projected` tree removes both
    /// recursions: an explicit frame stack replaces them, so a legal
    /// 4095-deep module renders on a 256 KiB stack (pinned by the
    /// small-stack tests in `tests/inf_interop08_projection_depth_tests.rs`).
    ///
    /// The bytes are unchanged: keys are emitted in the same insertion
    /// order `serde_json::json!` produced under `preserve_order` (enabled
    /// via `active-core` in the default build; the regression legs are
    /// default and `--all-features`), strings and numbers are rendered by
    /// `serde_json` itself so escaping and float formatting are identical,
    /// and record keys are escaped exactly as `to_serde` escaped them.
    /// Compact output matches `serde_json::to_string`; pretty output
    /// matches `serde_json::to_string_pretty` (two-space indent).
    fn write_json(value: &Projected, pretty: bool, out: &mut String) {
        let mut stack: Vec<JsonFrame<'_>> = Vec::new();
        push_json(value, 0, out, &mut stack);
        while let Some(mut frame) = stack.pop() {
            if !frame.started {
                frame.started = true;
                if frame.children.is_empty() {
                    // `{}` / `[]`: the close follows the open at once.
                    out.push(if frame.object { '}' } else { ']' });
                    continue;
                }
                if pretty {
                    out.push('\n');
                    write_json_indent(out, frame.level + 1);
                }
            } else if frame.children.is_empty() {
                // The last child was just written: close at this level.
                if pretty {
                    out.push('\n');
                    write_json_indent(out, frame.level);
                }
                out.push(if frame.object { '}' } else { ']' });
                continue;
            } else {
                out.push(',');
                if pretty {
                    out.push('\n');
                    write_json_indent(out, frame.level + 1);
                }
            }
            // Write the next child: its key (objects), then its value. The
            // parent frame goes back first, so a child frame (if any) sits
            // on top of it.
            let (key, child) = frame
                .children
                .pop()
                .expect("a non-empty frame always has a next child");
            let level = frame.level;
            if let Some(key) = key {
                out.push_str(&json_string(&key));
                out.push(':');
                if pretty {
                    out.push(' ');
                }
            }
            match child {
                JsonChild::Node(node) => {
                    stack.push(frame);
                    push_json(node, level + 1, out, &mut stack);
                }
                JsonChild::Raw(raw) => {
                    out.push_str(&raw);
                    stack.push(frame);
                }
                JsonChild::Object(fields) => {
                    stack.push(frame);
                    push_json_object(fields, level + 1, out, &mut stack);
                }
            }
        }
    }

    /// One child of a JSON container.
    enum JsonChild<'a> {
        /// A projected value: a scalar writes inline, a composite pushes a frame.
        Node(&'a Projected),
        /// A pre-rendered JSON scalar (a quoted string, a number, `true` /
        /// `false`) written verbatim.
        Raw(String),
        /// A nested object whose fields are children (the `$active.blob`
        /// inner object); its fields are written like any object's.
        Object(Vec<(String, JsonChild<'a>)>),
    }

    /// A JSON container being written: its children in reverse order (the
    /// next child to write is last), whether it has written a child yet,
    /// its indent level (pretty only), and whether it is an object.
    struct JsonFrame<'a> {
        children: Vec<(Option<String>, JsonChild<'a>)>,
        started: bool,
        level: usize,
        object: bool,
    }

    /// Write one projected node: a scalar writes inline, a composite writes
    /// its open token and pushes a frame. `level` is the node's own indent
    /// level: its children sit at `level + 1`, its close token at `level`.
    fn push_json<'a>(
        node: &'a Projected,
        level: usize,
        out: &mut String,
        stack: &mut Vec<JsonFrame<'a>>,
    ) {
        match node {
            Projected::Null => out.push_str("null"),
            Projected::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
            Projected::Int(number) => {
                out.push_str(
                    &serde_json::to_string(number).expect("an integer is always valid JSON"),
                );
            }
            Projected::Float(number) => {
                // `serde_json::Value::from(f64)` yields `Value::Null` for a
                // non-finite float, so a NaN or an infinity used to render as
                // JSON `null` -- silently, with no error and no marker,
                // indistinguishable from a real null while the protobuf
                // projection of the same module preserves the NaN bits
                // (INF-INTEROP-03). A non-finite float is therefore rendered
                // as a tagged object, following this renderer's existing
                // marker convention (`$env`, `$expr`, `$active.blob`). The tag
                // is unambiguous: a real null renders as bare `null`, a real
                // string as a bare JSON string, and a data record key starting
                // with `$` is escaped by doubling in the `Record` arm below,
                // so no data record can produce a bare `{"$float": ...}`
                // object. The tag preserves the float class only, not NaN
                // payload bits -- JSON has no vocabulary for them, and the
                // canonical form already normalizes every NaN to one quiet
                // NaN (`layout::canonical_f64`), so the class is exactly what
                // the canonical form preserves.
                if number.is_finite() {
                    out.push_str(
                        &serde_json::to_string(number)
                            .expect("a finite float is always valid JSON"),
                    );
                } else {
                    let tag = if number.is_nan() {
                        "NaN"
                    } else if *number == f64::INFINITY {
                        "Infinity"
                    } else {
                        "-Infinity"
                    };
                    push_json_object(
                        vec![("$float".to_string(), JsonChild::Raw(json_string(tag)))],
                        level,
                        out,
                        stack,
                    );
                }
            }
            Projected::Text(text) => out.push_str(&json_string(text)),
            Projected::DurationMs(ms) => {
                push_json_object(
                    vec![(
                        "ms".to_string(),
                        JsonChild::Raw(
                            serde_json::to_string(ms).expect("an integer is always valid JSON"),
                        ),
                    )],
                    level,
                    out,
                    stack,
                );
            }
            Projected::Quantity(value, unit) => {
                push_json_object(
                    vec![
                        ("value".to_string(), JsonChild::Node(value)),
                        ("unit".to_string(), JsonChild::Raw(json_string(unit))),
                    ],
                    level,
                    out,
                    stack,
                );
            }
            Projected::Array(items) => {
                out.push('[');
                let mut children: Vec<(Option<String>, JsonChild<'_>)> = items
                    .iter()
                    .map(|item| (None, JsonChild::Node(item)))
                    .collect();
                children.reverse();
                stack.push(JsonFrame {
                    children,
                    started: false,
                    level,
                    object: false,
                });
            }
            Projected::Record(fields) => {
                out.push('{');
                let mut children: Vec<(Option<String>, JsonChild<'_>)> = fields
                    .iter()
                    .map(|(name, value)| (Some(escape_json_key(name)), JsonChild::Node(value)))
                    .collect();
                children.reverse();
                stack.push(JsonFrame {
                    children,
                    started: false,
                    level,
                    object: true,
                });
            }
            Projected::Blob {
                hash,
                size,
                media_type,
                tainted,
            } => {
                // The inner object's fields are in `json!` insertion order
                // (`hash`, `size`, `media_type`, `tainted`), as the
                // pre-fix bytes prove.
                let inner = vec![
                    (
                        "hash".to_string(),
                        JsonChild::Raw(json_string(&format!(
                            "blake3:{}",
                            crate::ir::hash_hex(hash)
                        ))),
                    ),
                    (
                        "size".to_string(),
                        JsonChild::Raw(
                            serde_json::to_string(size).expect("an integer is always valid JSON"),
                        ),
                    ),
                    (
                        "media_type".to_string(),
                        JsonChild::Raw(json_string(media_type)),
                    ),
                    (
                        "tainted".to_string(),
                        JsonChild::Raw(
                            serde_json::to_string(tainted).expect("a boolean is always valid JSON"),
                        ),
                    ),
                ];
                push_json_object(
                    vec![("$active.blob".to_string(), JsonChild::Object(inner))],
                    level,
                    out,
                    stack,
                );
            }
            Projected::Env { name, default } => {
                // No default: exactly the shape Env always rendered,
                // `{"$env": name}`. A default gains the field, as a nested
                // projected value (INF-INTEROP-06): a string default stays
                // a JSON string, an integer stays a number, an operator
                // default collapses to its `$expr` tag. The `default` key
                // is part of the marker object, like `$float` and `$expr`:
                // a data record can never produce it, because a data key
                // starting with `$` is escaped by doubling in the `Record`
                // arm above.
                let mut fields = vec![("$env".to_string(), JsonChild::Raw(json_string(name)))];
                if let Some(default) = default {
                    fields.push(("default".to_string(), JsonChild::Node(default)));
                }
                push_json_object(fields, level, out, stack);
            }
            Projected::Expr(kind) => {
                push_json_object(
                    vec![("$expr".to_string(), JsonChild::Raw(json_string(kind)))],
                    level,
                    out,
                    stack,
                );
            }
        }
    }

    /// Write the open token of an object and push its frame. The fields are
    /// in emission order.
    fn push_json_object<'a>(
        fields: Vec<(String, JsonChild<'a>)>,
        level: usize,
        out: &mut String,
        stack: &mut Vec<JsonFrame<'a>>,
    ) {
        out.push('{');
        let mut children: Vec<(Option<String>, JsonChild<'_>)> = fields
            .into_iter()
            .map(|(key, child)| (Some(key), child))
            .collect();
        children.reverse();
        stack.push(JsonFrame {
            children,
            started: false,
            level,
            object: true,
        });
    }

    /// A string as JSON renders it: quoted, with `serde_json`'s escaping.
    fn json_string(text: &str) -> String {
        serde_json::to_string(text).expect("a string is always valid JSON")
    }

    /// A data record key as the JSON renderer emits it: a key starting with
    /// `$` would be byte-identical to a JSON marker (`$env`, `$expr`,
    /// `$active.blob`), so it is escaped by doubling, in the JSON renderer
    /// only: the protobuf projection has no markers and keeps the module's
    /// names.
    fn escape_json_key(name: &str) -> String {
        let mut key = name.to_string();
        if key.starts_with('$') {
            key.insert(0, '$');
        }
        key
    }

    /// One pretty-print indent level: two spaces, as `serde_json` writes.
    fn write_json_indent(out: &mut String, level: usize) {
        for _ in 0..level {
            out.push_str("  ");
        }
    }

    /// Project provenance as JSON, redacting every text field and key against
    /// `secrets` (the module's secret literals).
    ///
    /// This projection never fails: a redacted-key collision keeps the first
    /// entry (the same rule as [`provenance_lines`]).
    ///
    /// It is lossy on budget exhaustion: once the shared export redaction
    /// budget (`EXPORT_REDACTION_BUDGET`, 64 MiB) is spent, text values
    /// saturate to the hiding placeholder and the entry list ends -- later
    /// entries are silently dropped, with no marker that anything was
    /// dropped. The result is still a JSON object, never `null`: budget
    /// exhaustion truncates, it does not refuse. For the shared
    /// projection-loss vocabulary see the canonical loss table in
    /// [`to_redacted_json`] (INF-INTEROP-06).
    ///
    /// The `Value::Null` return exists only for a refused projection, which
    /// cannot happen in non-strict mode: the helper returns `None` only when
    /// a redacted-key collision is refused, and this call does not refuse
    /// collisions. A caller must therefore not read `null` as "the module
    /// has no provenance": this function takes a `Provenance`, not a module,
    /// and "no provenance" is expressed by the caller having nothing to
    /// pass (INF-INTEROP-07).
    ///
    /// Prefer [`provenance_json_for`]: it collects the module's secrets
    /// itself (including the raw bytes, so a non-UTF-8 secret is not
    /// published as hex) and is strict -- it returns `None` instead of
    /// silently keeping the first of two colliding entries. Note its `None`
    /// conflates two reasons -- no provenance, or a refused projection --
    /// see its docs.
    pub fn provenance_json(prov: &Provenance, secrets: &[String]) -> serde_json::Value {
        // The text-only entry point compares against the secrets' text; a module
        // caller (`provenance_json_for`) also passes the raw bytes, so a
        // non-UTF-8 secret is not published as hex.
        let raw: Vec<Vec<u8>> = secrets
            .iter()
            .map(|secret| secret.as_bytes().to_vec())
            .collect();
        let mut budget = EXPORT_REDACTION_BUDGET;
        // This helper has a `Value` return, so it cannot report a redacted-key
        // collision; it keeps the first entry (the same rule as
        // `provenance_lines`). `provenance_json_for` is strict.
        match provenance_json_with(prov, secrets, &raw, &mut budget, false) {
            Some(value) => value,
            None => serde_json::Value::Null,
        }
    }

    fn provenance_json_with(
        prov: &Provenance,
        secrets: &[String],
        raw_secrets: &[Vec<u8>],
        budget: &mut usize,
        strict_collisions: bool,
    ) -> Option<serde_json::Value> {
        // A 32-byte secret can be copied into a hash field verbatim. A hash has
        // no textual form to redact, so a copy is replaced by the marker rather
        // than published as hex. The placeholder and the 32-byte set are
        // computed once: doing it per entry is O(#hashes x #secrets) and was
        // measured at 2.4 MB of churn for 2 000 hashes.
        let raw_placeholder = hiding_placeholder_text(raw_secrets);
        let hash_secrets: std::collections::HashSet<&[u8]> = raw_secrets
            .iter()
            .filter(|secret| !secret.is_empty())
            .map(|secret| secret.as_slice())
            .collect();
        let hash_value = |hash: &[u8; 32], _secrets: &[Vec<u8>]| -> serde_json::Value {
            if hash_secrets.contains(hash.as_slice()) {
                serde_json::Value::from(raw_placeholder)
            } else {
                serde_json::Value::from(crate::ir::hash_hex(hash))
            }
        };
        let placeholder = hiding_placeholder(secrets);
        // `budget` is a parameter, not a capture: the closure stays alive while
        // the entry loop also charges keys against the same budget.
        let value = |text: &str, budget: &mut usize| {
            serde_json::Value::from(
                redacted_value_capped(text, secrets, budget).unwrap_or_else(|| placeholder.into()),
            )
        };
        let mut map = serde_json::Map::new();
        if let Some(producer) = &prov.producer {
            map.insert("producer".into(), value(producer, budget));
        }
        if prov.timestamp_ms != 0 {
            map.insert(
                "timestamp_ms".into(),
                serde_json::Value::from(prov.timestamp_ms),
            );
        }
        if let Some(model) = &prov.model {
            map.insert("model".into(), value(model, budget));
        }
        if let Some(tool) = &prov.tool {
            map.insert("tool".into(), value(tool, budget));
        }
        if let Some(parent) = prov.parent {
            map.insert("parent".into(), hash_value(&parent, raw_secrets));
        }
        let mut entries = serde_json::Map::new();
        for entry in first_entry_per_key(&prov.entries) {
            // A spent budget ends the entry list: emitting a placeholder key
            // would fabricate a name the module does not have.
            let Some(key) = redacted_key_capped(&entry.key, secrets, budget) else {
                break;
            };
            if entries.contains_key(&key) {
                // Two keys redacted to one. The line codec keeps the first
                // entry, so this one must agree; a wire caller is refused.
                if strict_collisions {
                    return None;
                }
                continue;
            }
            let value = match &entry.value {
                ProvValue::Text(t) => value(t, budget),
                ProvValue::Int(number) => serde_json::Value::from(*number),
                ProvValue::Flag(flag) => serde_json::Value::from(*flag),
                ProvValue::Hash(hash) => hash_value(hash, raw_secrets),
            };
            entries.insert(key, value);
        }
        map.insert("entries".into(), serde_json::Value::Object(entries));
        Some(serde_json::Value::Object(map))
    }

    /// Project a module's provenance, collecting its secret table first.
    ///
    /// Strict: a redacted-key collision refuses the projection (`None`)
    /// instead of silently keeping the first entry, as
    /// [`provenance_json`] does. Prefer this over [`provenance_json`] for
    /// that reason, and because it also passes the raw secret bytes, so a
    /// non-UTF-8 secret is not published as hex.
    ///
    /// `None` means two different things -- the module carries no
    /// provenance, or the projection was refused (a collision) -- and the
    /// return value alone cannot tell them apart. Check
    /// `module.provenance().is_none()` first when the distinction matters:
    /// `None` there means absence, `Some` means refusal (INF-INTEROP-07).
    ///
    /// Budget exhaustion is not a refusal here either: like
    /// [`provenance_json`], the entry list is truncated and values saturate
    /// to the marker, and the result is still `Some(object)`.
    pub fn provenance_json_for(module: &InfinityModule) -> Option<serde_json::Value> {
        let secrets = secret_literals(module);
        let raw = secret_bytes(module);
        let mut budget = EXPORT_REDACTION_BUDGET;
        module
            .provenance()
            .and_then(|prov| provenance_json_with(prov, &secrets, &raw, &mut budget, true))
    }
}

#[cfg(feature = "json")]
pub use projection::{
    provenance_json, provenance_json_for, to_redacted_json, to_redacted_json_pretty,
};

// ---------------------------------------------------------------------------
// Agent graph queries
// ---------------------------------------------------------------------------

/// Dotted paths for every named node (bindings plus table paths from the root).
pub fn value_paths(module: &InfinityModule) -> HashMap<NodeId, String> {
    // A binding or field name can contain a copy of a secret, and these paths are
    // handed to agents and logs, so keys are redacted here too.
    let secrets = secret_texts(module);
    let placeholder = hiding_placeholder(&secrets);
    let mut budget = EXPORT_REDACTION_BUDGET;
    let mut paths: HashMap<NodeId, String> = HashMap::new();
    let mut expanded = std::collections::HashSet::new();
    let mut stack: Vec<(NodeId, String, usize)> = Vec::new();
    // A binding is a root for the path walk: a secret under `cfg = {pw: ...}`
    // must report `cfg.pw`, not only `cfg`. Binding labels are path text too, so
    // they are charged against the same byte cap.
    let mut emitted = 0usize;
    // A binding label obeys the same rules as a dotted path: it is charged
    // against the export cap and never shares another node's label (pass 2,
    // #7). The fallback id label is applied in the deduplication pass below,
    // which sees every entry.
    let mut seen_bindings: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (name, id) in module.bindings() {
        let mut key = redacted_key_capped(name, &secrets, &mut budget)
            .unwrap_or_else(|| placeholder.to_string());
        if emitted.saturating_add(key.len()) > MAX_EXPORT_PATH_BYTES
            || !seen_bindings.insert(key.clone())
        {
            key = format!("@node[{}]", id.0);
        } else {
            emitted = emitted.saturating_add(key.len());
        }
        paths.insert(*id, key.clone());
        stack.push((*id, key, 0));
    }
    // An annotation subject can be a subtree that nothing else reaches. Push
    // those first and the module root last: the stack is LIFO, so the root's
    // real names are discovered before a synthetic annotation label can win.
    let mut annotations: Vec<&crate::ir::Annotation> = module.annotations().iter().collect();
    annotations.sort_by(|a, b| {
        a.node
            .cmp(&b.node)
            .then_with(|| annotation_rank(a).cmp(&annotation_rank(b)))
            .then_with(|| annotation_text(a).cmp(annotation_text(b)))
    });
    for (index, annotation) in annotations.into_iter().enumerate() {
        stack.push((annotation.node, format!("@annotation[{index}]"), 0));
        if let AnnotationKind::Constraint { expr, .. } = &annotation.kind {
            stack.push((*expr, format!("@constraint[{index}]"), 0));
        }
    }
    if let Some(root) = module.root() {
        stack.push((root, String::new(), 0));
    }
    let mut order: Vec<(NodeId, String)> = Vec::new();
    // A dotted path is materialized per node and shared with every child, so a
    // deep or wide module otherwise builds quadratic text. Past the cap a node
    // keeps a short identity label instead: still stable, still unique.
    while let Some((id, path, depth)) = stack.pop() {
        // A cyclic hand-built module must not hang the query.
        if !expanded.insert(id) {
            continue;
        }
        match module.get(id) {
            Some(Inode::Table { fields }) | Some(Inode::SchemaTable { fields, .. }) => {
                for (key, child) in fields {
                    // A path is structural: a spent budget still needs one per
                    // node, so the key saturates instead of stopping the walk.
                    let key = redacted_key_capped(key, &secrets, &mut budget)
                        .unwrap_or_else(|| placeholder.to_string());
                    let child_path = if depth >= MAX_EXPORT_PATH_DEPTH {
                        format!("@node[{}]", child.0)
                    } else if path.is_empty() {
                        key
                    } else {
                        format!("{path}.{key}")
                    };
                    let child_path = if depth < MAX_EXPORT_PATH_DEPTH
                        && emitted.saturating_add(child_path.len()) <= MAX_EXPORT_PATH_BYTES
                    {
                        emitted = emitted.saturating_add(child_path.len());
                        child_path
                    } else {
                        format!("@node[{}]", child.0)
                    };
                    stack.push((*child, child_path, depth + 1));
                }
            }
            _ => {}
        }
        order.push((id, path));
    }
    // Two nodes can reach the same text: two field names that redact to one
    // key, or a budget-saturated label. Deduplicating labels then silently
    // dropped a node from `why`/`impact` (cross-cutting pass 1, #8), so a
    // collision falls back to the id label, which is unique per node.
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (id, path) in order {
        if paths.contains_key(&id) {
            continue;
        }
        let chosen = if used.insert(path.clone()) {
            path
        } else {
            format!("@node[{}]", id.0)
        };
        paths.insert(id, chosen);
    }
    paths
}

fn annotation_rank(annotation: &crate::ir::Annotation) -> u8 {
    match &annotation.kind {
        AnnotationKind::Intent(_) => 0,
        AnnotationKind::Constraint { .. } => 1,
        AnnotationKind::AiImmutable(_) => 2,
    }
}

fn annotation_text(annotation: &crate::ir::Annotation) -> &str {
    match &annotation.kind {
        AnnotationKind::Intent(text) => text.as_str(),
        AnnotationKind::Constraint { source, .. } => source.as_str(),
        AnnotationKind::AiImmutable(_) => "",
    }
}

/// Stable label for a node: dotted path, binding, or `Kind[id]`.
///
/// Unmapped internal nodes (literals inside expressions, schema arguments) get a
/// kind-and-id label instead of a bare number so an agent's `why`/`impact`
/// output stays readable. Values are never included: a label must be safe to
/// print for a module that holds secrets.
pub fn node_label(module: &InfinityModule, id: NodeId) -> String {
    node_label_with(&value_paths(module), module, id)
}

/// [`node_label`] with a precomputed path map.
///
/// `value_paths` is O(module); building it per node made `impact`/`why`
/// quadratic.
fn node_label_with(paths: &HashMap<NodeId, String>, module: &InfinityModule, id: NodeId) -> String {
    if let Some(path) = paths.get(&id) {
        return path.clone();
    }
    match module.get(id) {
        Some(node) => format!("{}[{}]", node.kind().name(), id.0),
        None => format!("node{}", id.0),
    }
}

/// Split a dotted path into segments, reversing the escaping `merge.rs`
/// applies to field names in conflict paths (`escape_field`): `\\` is one
/// literal backslash, `\.` is a literal dot, and `\<` at the start of a
/// segment is a literal `<` (a leading `<` would otherwise read as one of
/// the merge markers `<bindings>`, `<annotations>`, `<provenance>` or
/// `<extensions>`).
///
/// A backslash before any other character, and a dangling trailing
/// backslash, stay literal: no path that contains no escape sequence
/// changes meaning, so every plain `server.port` path resolves exactly as
/// before.
fn split_escaped_path(path: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut chars = path.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.peek() {
                Some('.') => {
                    chars.next();
                    current.push('.');
                }
                Some('\\') => {
                    chars.next();
                    current.push('\\');
                }
                Some('<') if current.is_empty() => {
                    chars.next();
                    current.push('<');
                }
                _ => current.push('\\'),
            },
            '.' => {
                segments.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    segments.push(current);
    segments
}

/// Resolve a dotted path the way the evaluator does (table fields, then
/// single-segment bindings).
///
/// A path segment is unescaped the way `merge.rs` escapes field names in
/// conflict paths (`escape_field`, `src/merge.rs`): `\.` is a literal dot
/// in a field name, `\\` a literal backslash, and a leading `\<` a
/// literal `<` -- so a merge conflict path resolves in the module it names
/// (INF-INTEROP-07). A backslash before any other character, and a dangling
/// trailing backslash, stay literal.
///
/// The binding fallback is driven by the parsed segment count (one segment),
/// not by whether the raw text contains a dot, so a binding whose name
/// contains a literal dot resolves via its escaped spelling too.
///
/// Note: [`value_paths`] joins raw keys with `.` and does not escape, so its
/// labels do not round-trip through here when a field name contains a `.`.
pub fn resolve_path(module: &InfinityModule, path: &str) -> Option<NodeId> {
    let segments = split_escaped_path(path);
    if let Some(root) = module.root() {
        let mut current = root;
        let mut found = true;
        for segment in &segments {
            // Follow `Ref`/`Semantic` wrappers before matching the node as a
            // table (R2-INF-IOP-03): both are transparent to the value, and
            // the evaluator follows them, so the path walk must too. The
            // dereference happens per segment, so the empty path (`""`, one
            // empty segment) keeps its existing meaning, and the returned
            // node id is never dereferenced: only descent follows wrappers.
            // The segment walk itself cannot loop -- each segment descends
            // exactly one edge and the segment list is finite -- so the
            // visited set and the `PROJECTION_DEPTH` bound cover only the
            // unwrap chain.
            current = match deref_path_wrappers(module, current) {
                Some(id) => id,
                None => {
                    found = false;
                    break;
                }
            };
            match module.get(current) {
                Some(Inode::Table { fields }) | Some(Inode::SchemaTable { fields, .. }) => {
                    match fields.iter().find(|(name, _)| name == segment) {
                        Some((_, child)) => current = *child,
                        None => {
                            found = false;
                            break;
                        }
                    }
                }
                _ => {
                    found = false;
                    break;
                }
            }
        }
        if found {
            return Some(current);
        }
    }
    if segments.len() == 1 {
        return module
            .bindings()
            .iter()
            .find(|(name, _)| name == &segments[0])
            .map(|(_, id)| *id);
    }
    None
}

/// Follow `Ref`/`Semantic` wrappers from `id` until a non-wrapper node is
/// reached, mirroring `build_projected` and `resolves_to_secret`, which treat
/// both wrappers as transparent to the value.
///
/// Returns `None` -- fail closed -- when the chain cycles (a `Ref` cycle; a
/// validated module cannot contain one, but `resolve_path` takes arbitrary
/// hand-built modules), when it runs past `PROJECTION_DEPTH` unwraps, or
/// when a `Ref` target does not exist in the module.
fn deref_path_wrappers(module: &InfinityModule, mut id: NodeId) -> Option<NodeId> {
    let mut visited: HashSet<NodeId> = HashSet::new();
    let mut hops = 0usize;
    while let Some(Inode::Ref(inner) | Inode::Semantic { inner, .. }) = module.get(id) {
        if !visited.insert(id) {
            return None;
        }
        hops += 1;
        if hops > PROJECTION_DEPTH {
            return None;
        }
        id = *inner;
    }
    if hops > 0 && module.get(id).is_none() {
        return None;
    }
    Some(id)
}

fn adjacency(module: &InfinityModule) -> (Vec<Vec<NodeId>>, Vec<Vec<NodeId>>) {
    let count = module.node_count();
    let mut deps = vec![Vec::new(); count];
    let mut dependents = vec![Vec::new(); count];
    for (index, node) in module.nodes().iter().enumerate() {
        for child in node.children() {
            if child.index() < count {
                deps[index].push(child);
                dependents[child.index()].push(NodeId(index as u32));
            }
        }
    }
    (deps, dependents)
}

fn walk(adjacency: &[Vec<NodeId>], start: NodeId) -> Vec<NodeId> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut stack = vec![start];
    seen.insert(start);
    while let Some(id) = stack.pop() {
        for next in &adjacency[id.index()] {
            if seen.insert(*next) {
                out.push(*next);
                stack.push(*next);
            }
        }
    }
    out
}

/// Transitive dependents (nodes affected by a change), sorted by label.
///
/// Parent tables are included: an agent asking "what does changing this node
/// affect?" needs the tables that must be re-evaluated as much as the leaves.
pub fn impact(module: &InfinityModule, id: NodeId) -> Vec<String> {
    if id.index() >= module.node_count() {
        return Vec::new();
    }
    let (_, dependents) = adjacency(module);
    let paths = value_paths(module);
    let mut labels: Vec<String> = walk(&dependents, id)
        .into_iter()
        .map(|node| node_label_with(&paths, module, node))
        .collect();
    labels.sort();
    labels.dedup();
    labels
}

/// Transitive dependencies (what a node is built from), sorted by label.
pub fn why(module: &InfinityModule, id: NodeId) -> Vec<String> {
    if id.index() >= module.node_count() {
        return Vec::new();
    }
    let (deps, _) = adjacency(module);
    let paths = value_paths(module);
    let mut labels: Vec<String> = walk(&deps, id)
        .into_iter()
        .map(|node| node_label_with(&paths, module, node))
        .collect();
    labels.sort();
    labels.dedup();
    labels
}

/// Direct dependents, sorted by node id.
pub fn dependents(module: &InfinityModule, id: NodeId) -> Vec<NodeId> {
    let (_, dependents) = adjacency(module);
    let mut out = dependents.get(id.index()).cloned().unwrap_or_default();
    out.sort_unstable();
    out.dedup();
    out
}

/// Direct dependencies, sorted by node id.
pub fn dependencies(module: &InfinityModule, id: NodeId) -> Vec<NodeId> {
    let mut out = module
        .get(id)
        .map(|node| node.children())
        .unwrap_or_default();
    out.sort_unstable();
    out.dedup();
    out
}

/// Nodes in the subgraph rooted at `roots` (the cone they depend on).
pub fn subgraph(module: &InfinityModule, roots: &[NodeId]) -> Vec<NodeId> {
    let (deps, _) = adjacency(module);
    let mut seen: HashSet<NodeId> = HashSet::new();
    let mut order = Vec::new();
    let mut queue: VecDeque<NodeId> = VecDeque::new();
    for root in roots {
        if module.get(*root).is_some() && seen.insert(*root) {
            order.push(*root);
            queue.push_back(*root);
        }
    }
    while let Some(node) = queue.pop_front() {
        for dep in &deps[node.index()] {
            if seen.insert(*dep) {
                order.push(*dep);
                queue.push_back(*dep);
            }
        }
    }
    order
}

/// Dotted paths of the secret-tainted cone: every path whose subtree holds a
/// secret, including ancestors, plus the secret node's own path. Labels only.
pub fn secret_tainted_paths(module: &InfinityModule) -> Vec<String> {
    let mut tainted: Vec<bool> = vec![false; module.node_count()];
    // A node is tainted when it is a secret or a descendant of one. Propagate
    // from every secret across the reverse edges (`dependents`): one pass over
    // each edge, cycle-safe, and it cannot miss a node whose only route to the
    // secret is a back edge (a post-order walk marked such a node done early).
    let (_, dependents) = adjacency(module);
    let mut queue: std::collections::VecDeque<NodeId> = module
        .nodes()
        .iter()
        .enumerate()
        .filter(|(_, node)| node.is_secret())
        .map(|(index, _)| NodeId(index as u32))
        .collect();
    for id in &queue {
        tainted[id.index()] = true;
    }
    while let Some(id) = queue.pop_front() {
        for parent in &dependents[id.index()] {
            if !tainted[parent.index()] {
                tainted[parent.index()] = true;
                queue.push_back(*parent);
            }
        }
    }
    let paths = value_paths(module);
    let mut out: Vec<String> = module
        .nodes()
        .iter()
        .enumerate()
        .filter(|(index, _)| tainted[*index])
        .filter_map(|(index, _)| paths.get(&NodeId(index as u32)).cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Render provenance as stable `key=value` lines (values redacted when they
/// contain a secret literal).
pub fn provenance_lines(module: &InfinityModule) -> Vec<String> {
    let Some(prov) = module.provenance() else {
        return Vec::new();
    };
    let secrets = secret_texts(module);
    let raw_secrets = secret_bytes(module);
    let placeholder = hiding_placeholder(&secrets);
    let mut budget = EXPORT_REDACTION_BUDGET;
    let value = |text: &str, budget: &mut usize| {
        redacted_value_capped(text, &secrets, budget).unwrap_or_else(|| placeholder.to_string())
    };
    let mut lines = Vec::new();
    if let Some(producer) = &prov.producer {
        lines.push(format!(
            "producer={}",
            escape_line(&value(producer, &mut budget))
        ));
    }
    if prov.timestamp_ms != 0 {
        lines.push(format!("timestamp_ms={}", prov.timestamp_ms));
    }
    if let Some(model) = &prov.model {
        lines.push(format!("model={}", escape_line(&value(model, &mut budget))));
    }
    if let Some(tool) = &prov.tool {
        lines.push(format!("tool={}", escape_line(&value(tool, &mut budget))));
    }
    let raw_placeholder = hiding_placeholder_text(&raw_secrets);
    let hash_secrets: std::collections::HashSet<&[u8]> = raw_secrets
        .iter()
        .filter(|secret| !secret.is_empty())
        .map(|secret| secret.as_slice())
        .collect();
    let hash_text = |hash: &[u8; 32]| -> String {
        if hash_secrets.contains(hash.as_slice()) {
            raw_placeholder.to_string()
        } else {
            format!("blake3:{}", crate::ir::hash_hex(hash))
        }
    };
    if let Some(parent) = prov.parent {
        lines.push(format!("parent={}", hash_text(&parent)));
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for entry in first_entry_per_key(&prov.entries) {
        // Same rule as the JSON projection: a spent budget ends the list.
        let Some(key) = redacted_key_capped(&entry.key, &secrets, &mut budget) else {
            break;
        };
        // Two keys that redact to one must not produce two lines for one key;
        // the JSON projection keeps the same first entry.
        if !seen.insert(key.clone()) {
            continue;
        }
        let value = match &entry.value {
            ProvValue::Text(text) => escape_line(&value(text, &mut budget)),
            ProvValue::Int(number) => number.to_string(),
            ProvValue::Flag(flag) => flag.to_string(),
            ProvValue::Hash(hash) => hash_text(hash),
        };
        lines.push(format!("{}={value}", escape_line(&key)));
    }
    lines
}

/// Intent annotations attached to a node (agent-facing helper).
///
/// Text is redacted against the module's secret literals with the *storage* rule
/// (each occurrence replaced), so the answer matches what a decoded module
/// yields: canonicalization stores annotations in that form.
pub fn intents(module: &InfinityModule, id: NodeId) -> Vec<String> {
    let secrets = secret_texts(module);
    let placeholder = hiding_placeholder(&secrets);
    let mut budget = EXPORT_REDACTION_BUDGET;
    module
        .annotations()
        .iter()
        .filter(|annotation| annotation.node == id)
        .filter_map(|annotation| match &annotation.kind {
            // `redacted_key` is exactly the storage rule: replace each
            // occurrence, keeping the marker when the marker is safe.
            AnnotationKind::Intent(text) => Some(
                redacted_key_capped(text, &secrets, &mut budget)
                    .unwrap_or_else(|| placeholder.to_string()),
            ),
            _ => None,
        })
        .collect()
}

/// Nodes flagged `@ai_immutable = true` (agents must not rewrite them).
pub fn immutable_nodes(module: &InfinityModule) -> Vec<NodeId> {
    let mut out: Vec<NodeId> = module
        .annotations()
        .iter()
        .filter_map(|annotation| match &annotation.kind {
            AnnotationKind::AiImmutable(true) => Some(annotation.node),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Provenance entries as typed pairs (sorted by key).
///
/// **Raw accessor**: keys and text values are *not* redacted, because a caller
/// that handles the typed record may need the exact bytes. Use
/// [`provenance_json`] or [`provenance_lines`] for output that leaves the
/// process.
pub fn provenance_pairs(prov: &Provenance) -> Vec<&ProvEntry> {
    let mut entries: Vec<&ProvEntry> = prov.entries.iter().collect();
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    entries
}

/// Build a module from a parsed text document (feature `active-core`).
///
/// This is the convenience entry point used by agents: parse Active source,
/// then hand the module to the codec.
#[cfg(feature = "active-core")]
pub fn from_active_source(source: &str, name: &str) -> Result<InfinityModule> {
    let core = active_core::parse(source, name).map_err(|diagnostics| {
        // Carry the first diagnostic (INF-INTEROP-05): the old generic
        // `Error::Encode("Active source failed to parse")` discarded the
        // parser's line/column/message, leaving a parse failure
        // undebuggable. The parser returns its hard errors in source
        // order (lexer errors first), so the first one is the fault the
        // caller must fix first; the count is not preserved -- only the
        // first diagnostic travels. The message is safe to surface: the
        // active-core 1.4.0 parser names token kinds, keys and type
        // names in its messages and never quotes a string literal's
        // content, so it cannot carry secret material. `parse` never
        // returns an empty error list (it returns `Ok` instead), so the
        // `None` arm is defensive only.
        match diagnostics.first() {
            Some(diagnostic) => {
                let (line, column) = diagnostic
                    .span
                    .as_ref()
                    .map(|span| (span.line, span.column))
                    .unwrap_or((0, 0));
                Error::Parse {
                    line,
                    column,
                    message: diagnostic.message.clone(),
                }
            }
            None => Error::Parse {
                line: 0,
                column: 0,
                message: "Active source failed to parse".to_string(),
            },
        }
    })?;
    from_active_core(&core)
}

#[cfg(test)]
mod projection_depth_tests {
    use super::*;

    /// A module whose root is `depth` nested single-field Tables over one
    /// leaf `Int(1)`: the root Table is at projection depth 0, so the leaf
    /// sits at projection depth `depth`.
    fn nested_tables(depth: usize) -> InfinityModule {
        let mut module = InfinityModule::new();
        let mut cur = module.push(Inode::Int(1));
        for _ in 0..depth {
            cur = module.push(Inode::Table {
                fields: vec![("v".to_string(), cur)],
            });
        }
        module.set_root(Some(cur));
        module
    }

    /// Project a module's root without encoding it first, so the projection
    /// ceiling itself is the only gate under test.
    fn project_direct(module: &InfinityModule) -> Result<Projected> {
        let secrets: Vec<String> = Vec::new();
        let hash_secrets: Vec<Vec<u8>> = Vec::new();
        let mut budget = 0usize;
        let mut redaction = PROJECTION_REDACTION_BUDGET;
        let mut bytes = 256usize << 20;
        build_projected(
            module,
            module.root(),
            &secrets,
            &hash_secrets,
            SECRET_MARKER,
            0,
            &mut budget,
            &mut redaction,
            &mut bytes,
        )
    }

    /// INF-INTEROP-08: the projection ceiling is the codec's 4096, counted
    /// in edges from the projected node. The leaf of a 4096-table module
    /// sits at depth 4096 and projects; the leaf of a 4097-table module
    /// sits at depth 4097 and is refused with `infinity/limit`. This pins
    /// the ceiling itself: through the public API the codec refuses a
    /// module past depth 4096 first (`infinity/depth`), so this refusal is
    /// only reachable for a hand-built module projected without encoding.
    #[test]
    fn projection_depth_ceiling_is_4096_edges() {
        let at = nested_tables(4096);
        project_direct(&at).expect("a leaf at projection depth 4096 must project");
        let past = nested_tables(4097);
        let error =
            project_direct(&past).expect_err("a leaf at projection depth 4097 must be refused");
        assert_eq!(error.code(), "infinity/limit", "{error}");
        match error {
            Error::Limit { kind, limit } => {
                assert_eq!(kind, "projection depth", "{error}");
                assert_eq!(limit, PROJECTION_DEPTH as u64, "{error}");
                assert_eq!(limit, 4096, "{error}");
            }
            other => panic!("expected Error::Limit, got {other:?}"),
        }
    }
}
