//! Regression tests for CAND-R2-INF-DEC02-OPT-C (MEDIUM, defence-in-depth).
//!
//! `ir::check_acyclic` / `ir::check_depth` walked node children only, so a
//! hand-built in-memory module with an annotation cycle or a >128-edge
//! annotation chain passed `validate_structure` (R2-INF-DEC-02 section 9
//! Option C, filed as a new candidate first-fix item by Bud 2026-11-22
//! ~07:06 CST; DEC-02 itself stays closed -- such a module cannot be
//! ENCODED, because `prepare()` refuses it via `check_annotation_graph` /
//! `check_combined_depth`, and cannot arrive via DECODE, because
//! `Validated` refuses it).
//!
//! The fix joins the annotation-expression edges into the two IR sweeps,
//! mirroring `validate::Validated` (`check_acyclic` / `check_depth` over
//! the combined graph): an annotation cycle is refused with
//! `Error::Cycle`, and an annotation chain counts against `max_depth`
//! exactly as a content chain does.
//!
//! Scope note (read before "fixing" the last test): `validate_structure`
//! enforces the CALLER's ceiling over the combined graph, and -- since
//! CAND-R2-INF-DEC02-OPT-C-R1-S8 -- the absolute 128 annotation-edge
//! ceiling too, by a third IR sweep (`check_annotation_depth`) that
//! refuses with `Error::Limit { kind: "annotation depth", limit: 128 }`
//! regardless of the caller's ceiling. The ceiling is still also
//! enforced at the encode boundary (`prepare` /
//! `check_annotation_graph`) and at the decode boundary
//! (`Validated::check_annotation_depth`). The last test's final pin
//! changed with R1-S8: a 200-edge chain is now REFUSED by
//! `validate_structure` at 4096 (and at any ceiling), where it used to
//! pass by design -- that old pin is superseded, see
//! `tests/r2_inf_dec02_opt_c_r1_s8_tests.rs`, which pins the new
//! ceiling, its exact 128/129 boundary, and the annotation/content
//! asymmetry (content depth still follows the caller's ceiling).

use active_infinity::{AnnotationKind, Error, InfinityModule, Inode, Limits, NodeId};

/// `edges` Constraint annotations over `edges + 1` Null nodes: node `i`
/// carries `Constraint { expr: node i + 1 }`.
fn chain_module(edges: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut ids = Vec::with_capacity(edges + 1);
    for _ in 0..=edges {
        ids.push(module.push(Inode::Null));
    }
    for i in 0..edges {
        module.annotate(
            ids[i],
            AnnotationKind::Constraint {
                source: "chain".to_string(),
                expr: ids[i + 1],
            },
        );
    }
    module.set_root(Some(ids[0]));
    module
}

/// A content chain of `edges` edges: nested single-element arrays, the
/// leaf a Null node. No annotations at all, so its annotation depth is
/// 0 while its content (combined) depth is `edges + 1`.
/// (CAND-R2-INF-DEC02-OPT-C-R1-S8: the default-ceiling boundary test
/// uses this instead of `chain_module`, because an annotation chain
/// past 128 edges is now refused by the absolute ceiling.)
fn content_chain_module(edges: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut child = module.push(Inode::Null);
    for _ in 0..edges {
        child = module.push(Inode::Array {
            elements: vec![child],
        });
    }
    module.set_root(Some(child));
    module
}

/// Two Null nodes, each annotated with a Constraint whose expression is
/// the other: a 2-cycle through annotation edges only.
fn cycle_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let a = module.push(Inode::Null);
    let b = module.push(Inode::Null);
    module.set_root(Some(a));
    module.annotate(
        a,
        AnnotationKind::Constraint {
            source: "cycle".to_string(),
            expr: b,
        },
    );
    module.annotate(
        b,
        AnnotationKind::Constraint {
            source: "cycle".to_string(),
            expr: a,
        },
    );
    module
}

/// One Null node annotated with a Constraint whose expression is itself.
fn self_loop_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let node = module.push(Inode::Null);
    module.set_root(Some(node));
    module.annotate(
        node,
        AnnotationKind::Constraint {
            source: "self".to_string(),
            expr: node,
        },
    );
    module
}

fn assert_cycle(error: &Error, node: u32) {
    assert_eq!(error.code(), "infinity/cycle", "{error}");
    match error {
        Error::Cycle { node: got } => {
            assert_eq!(*got, node, "the cycle must report the lowest unpeeled node")
        }
        other => panic!("expected Error::Cycle, got {other:?}"),
    }
}

fn assert_depth(error: &Error, limit: u32) {
    assert_eq!(error.code(), "infinity/depth", "{error}");
    match error {
        Error::Depth { limit: got } => assert_eq!(
            *got, limit,
            "the depth refusal must name the caller's ceiling"
        ),
        other => panic!("expected Error::Depth, got {other:?}"),
    }
}

fn assert_annotation_limit(error: &Error) {
    assert_eq!(error.code(), "infinity/limit", "{error}");
    match error {
        Error::Limit { kind, limit } => {
            assert_eq!(
                *kind, "annotation depth",
                "the refusal must name the annotation-depth ceiling"
            );
            assert_eq!(
                *limit, 128,
                "the refusal must name the absolute 128-edge ceiling"
            );
        }
        other => panic!("expected Error::Limit annotation depth 128, got {other:?}"),
    }
}

#[test]
fn dec02_opt_c_annotation_cycle_refused_by_validate_structure() {
    // The 2-cycle: no content edge at all, so the pre-fix sweeps (node
    // children only) saw an acyclic graph and `validate_structure`
    // returned Ok. With the annotation edges joined in, the Kahn peel
    // cannot order either node and reports the lowest one.
    let module = cycle_module();
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("an annotation 2-cycle must be refused by validate_structure");
    assert_cycle(&error, 0);
    // The sweep itself, not only the `validate_structure` wrapper.
    let error = module
        .check_acyclic(2)
        .expect_err("check_acyclic must refuse an annotation 2-cycle");
    assert_cycle(&error, 0);

    // Self-loop variant: a Constraint whose expression is its own
    // subject. The wire validator's CSR fix (rework 6 fix1d) refused
    // exactly this shape; the IR sweep must too.
    let module = self_loop_module();
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("a self-referential annotation must be refused by validate_structure");
    assert_cycle(&error, 0);
    let error = module
        .check_acyclic(1)
        .expect_err("check_acyclic must refuse a self-referential annotation");
    assert_cycle(&error, 0);
}

#[test]
fn dec02_opt_c_deep_annotation_chain_refused_by_validate_structure() {
    // The audit's 200-edge chain over Null nodes: node-children depth 1
    // everywhere, so the pre-fix depth sweep saw nothing past the
    // ceiling. With the annotation edges joined in, the combined depth
    // is 201 and the strict ceiling of 128 refuses it.
    let module = chain_module(200);
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("a 200-edge annotation chain must be refused at the strict ceiling");
    assert_depth(&error, 128);
    // The sweep itself, not only the `validate_structure` wrapper.
    let error = module
        .check_depth(128)
        .expect_err("check_depth must refuse a 200-edge annotation chain at 128");
    assert_depth(&error, 128);
}

#[test]
fn dec02_opt_c_annotation_chain_boundary_at_the_strict_ceiling() {
    // Boundary of the combined-depth rule: an annotation chain of N
    // edges has combined depth N + 1 (depth is 1-based, as in
    // `validate::check_depth`), so at the strict ceiling of 128 the
    // 127-edge chain is the last one admitted and the 128-edge chain is
    // the first one refused. This mirrors the wire `check_depth` under
    // strict limits exactly -- content and annotation edges both count.
    let at_ceiling = chain_module(127);
    at_ceiling
        .validate_structure(u64::MAX, 128)
        .expect("a 127-edge annotation chain (combined depth 128) must pass");
    let past_ceiling = chain_module(128);
    let error = past_ceiling
        .validate_structure(u64::MAX, 128)
        .expect_err("a 128-edge annotation chain (combined depth 129) must be refused");
    assert_depth(&error, 128);
}

#[test]
fn dec02_opt_c_benign_annotation_chain_still_passes() {
    // The fix refuses only what is past the ceiling; it does not shrink
    // the accepted set. A short chain and a single annotation pass, and
    // a mixed shape (a content edge AND an annotation edge off the same
    // subject) passes with combined depth 2.
    let short = chain_module(2);
    short
        .validate_structure(u64::MAX, 128)
        .expect("a 2-edge annotation chain must pass");
    let single = chain_module(1);
    single
        .validate_structure(u64::MAX, 128)
        .expect("a single annotation edge must pass");
    let mut mixed = InfinityModule::new();
    let child = mixed.push(Inode::Int(1));
    let other = mixed.push(Inode::Int(2));
    let subject = mixed.push(Inode::Array {
        elements: vec![child],
    });
    mixed.set_root(Some(subject));
    mixed.annotate(
        subject,
        AnnotationKind::Constraint {
            source: "mixed".to_string(),
            expr: other,
        },
    );
    mixed
        .validate_structure(u64::MAX, 128)
        .expect("a subject with one content edge and one annotation edge must pass");

    // Scope pin, SUPERSEDED by CAND-R2-INF-DEC02-OPT-C-R1-S8 (see the
    // module header): the absolute 128 annotation-edge ceiling used to
    // be only the encode (`prepare` / `check_annotation_graph`) and
    // decode (`Validated::check_annotation_depth`) boundaries' job, so
    // a 200-edge chain passed `validate_structure` when the caller
    // passed a ceiling above its combined depth (4096, the default).
    // The 1054 pin existed so this exact layering change would fail
    // loudly instead of drifting silently -- and it did. The third IR
    // sweep now refuses the chain here too, at any caller ceiling.
    let module = chain_module(200);
    let error = module
        .validate_structure(u64::MAX, 4096)
        .expect_err("a 200-edge chain must now be refused at the 4096 ceiling (R1-S8)");
    assert_annotation_limit(&error);
}

#[test]
fn dec02_opt_c_zero_max_depth_rejected_before_acyclicity_check() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L1 (row 1143): the `validate_structure`
    // doc promises `max_depth` 0 is rejected with `Error::InvalidArgument`,
    // but `validate_structure` ran `check_acyclic` before `check_depth`,
    // so a module with an annotation cycle and `max_depth` 0 got
    // `Error::Cycle` instead. The `max_depth == 0` check is hoisted to
    // the top of `validate_structure`, so the argument error wins over
    // every module-dependent refusal, exactly as `check_depth` already
    // rejected 0 on its own. Both annotation-cycle shapes in this file
    // are pinned (self-loop first, then the 2-cycle); the acyclic
    // control below proves 0 was already `InvalidArgument` without a
    // cycle, and the 128 control proves non-zero behaviour is unchanged.
    let module = self_loop_module();
    let error = module
        .validate_structure(u64::MAX, 0)
        .expect_err("max_depth 0 must be rejected with InvalidArgument even for a cyclic module");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    match error {
        Error::InvalidArgument(msg) => {
            assert_eq!(msg, "max_depth must be non-zero")
        }
        other => panic!("expected Error::InvalidArgument, got {other:?}"),
    }

    // The 2-cycle shape: same hoist, same argument error.
    let module = cycle_module();
    let error = module
        .validate_structure(u64::MAX, 0)
        .expect_err("max_depth 0 must be rejected with InvalidArgument even for a 2-cycle module");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    match error {
        Error::InvalidArgument(msg) => {
            assert_eq!(msg, "max_depth must be non-zero")
        }
        other => panic!("expected Error::InvalidArgument, got {other:?}"),
    }

    // Acyclic control: a single Null node, no annotations. This returned
    // `InvalidArgument` before the fix too (the acyclicity sweep passed
    // and `check_depth` rejected 0); it must keep doing so.
    let mut acyclic = InfinityModule::new();
    let node = acyclic.push(Inode::Null);
    acyclic.set_root(Some(node));
    let error = acyclic
        .validate_structure(u64::MAX, 0)
        .expect_err("max_depth 0 must be rejected with InvalidArgument for an acyclic module");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    match error {
        Error::InvalidArgument(msg) => {
            assert_eq!(msg, "max_depth must be non-zero")
        }
        other => panic!("expected Error::InvalidArgument, got {other:?}"),
    }

    // Non-zero behaviour unchanged: the self-loop module at the normal
    // ceiling is still refused with `Cycle`, as the first test pins.
    let module = self_loop_module();
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("a self-referential annotation must still be refused at max_depth 128");
    assert_cycle(&error, 0);
}

/// Longest path over the public edge list, in nodes, computed from
/// `edges_including_annotations()` itself: a Kahn longest-path pass over
/// the (dependency -> dependent) edges. This is an independent oracle
/// over the public graph, not the sweep implementation -- it is what
/// the sweep must agree with, in the reverse direction, for every
/// refusal to be identical.
fn longest_public_path_len(edges: &[(NodeId, NodeId)], count: usize) -> usize {
    let mut outgoing: Vec<Vec<u32>> = vec![Vec::new(); count];
    let mut incoming = vec![0u32; count];
    for (from, to) in edges {
        outgoing[from.0 as usize].push(to.0);
        incoming[to.0 as usize] = incoming[to.0 as usize].saturating_add(1);
    }
    let mut depth = vec![1usize; count];
    let mut queue: std::collections::VecDeque<u32> = incoming
        .iter()
        .enumerate()
        .filter(|(_, degree)| **degree == 0)
        .map(|(node, _)| node as u32)
        .collect();
    let mut processed = 0usize;
    while let Some(node) = queue.pop_front() {
        processed += 1;
        let next = depth[node as usize] + 1;
        for target in &outgoing[node as usize] {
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
    assert_eq!(
        processed, count,
        "the public graph must be acyclic for a longest path to exist"
    );
    depth.into_iter().max().unwrap_or(0)
}

/// Reverse Shape A (review of the 1054 fix, finding F5(b)): a content
/// chain of `depth` nodes whose deepest node -- the root -- is the
/// expression of a `Constraint` on an off-path node. The public edge
/// `(root, off_path)` extends the longest public path by one, so the
/// longest path over `edges_including_annotations()` is `depth + 1`.
/// Returns the module, the chain root, and the off-path subject.
fn reverse_shape_a_module(depth: usize) -> (InfinityModule, NodeId, NodeId) {
    let mut module = InfinityModule::new();
    let mut chain: Vec<NodeId> = Vec::with_capacity(depth);
    chain.push(module.push(Inode::Null));
    for _ in 1..depth {
        let child = *chain.last().unwrap();
        chain.push(module.push(Inode::Array {
            elements: vec![child],
        }));
    }
    let root = *chain.last().unwrap();
    module.set_root(Some(root));
    let off_path = module.push(Inode::Null);
    module.annotate(
        off_path,
        AnnotationKind::Constraint {
            source: "reverse-shape-a".to_string(),
            expr: root,
        },
    );
    (module, root, off_path)
}

#[test]
fn dec02_opt_c_r1_l3_reverse_shape_a_mixed_graph_refuses_at_max_depth_plus_one() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L3 (row 1145; review of the 1054 fix,
    // finding F3, missing test -- this also covers F5(b), reverse
    // Shape A): a mixed content-plus-annotation graph whose longest
    // path over `edges_including_annotations()` is exactly
    // `max_depth + 1` must be refused at `max_depth` and admitted at
    // `max_depth + 1`. The sweeps traverse the reverse graph
    // (dependent -> dependency, subject -> expression), so the longest
    // path they see is the same path read backwards; if a sweep ever
    // dropped the annotation edge, or counted the mixed path short,
    // the `max_depth` refusal below would go missing.
    //
    // The shape: a 4096-node content chain (leaf to root) plus an
    // off-path node whose Constraint expression is the chain root.
    // Public edges run dependency -> dependent, so the longest public
    // path is leaf -> ... -> root -> off-path: 4097 nodes.
    let (module, root, off_path) = reverse_shape_a_module(4096);
    let edges = module.edges_including_annotations();
    assert!(
        edges.contains(&(root, off_path)),
        "the public edge list must contain the (root, off-path) annotation edge"
    );
    assert_eq!(
        longest_public_path_len(&edges, module.node_count()),
        4097,
        "the longest path over edges_including_annotations() must be max_depth + 1"
    );
    let error = module
        .validate_structure(u64::MAX, 4096)
        .expect_err("a 4097-long mixed graph must be refused at max_depth 4096");
    assert_depth(&error, 4096);
    module
        .validate_structure(u64::MAX, 4097)
        .expect("the same graph must pass at max_depth 4097");
    // The sweep itself, not only the `validate_structure` wrapper.
    let error = module
        .check_depth(4096)
        .expect_err("check_depth must refuse a 4097-long mixed graph at 4096");
    assert_depth(&error, 4096);
    module
        .check_depth(4097)
        .expect("check_depth must admit the same graph at 4097");
}

#[test]
fn dec02_opt_c_r1_l4_check_acyclic_rejects_wrong_count() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L4 (row 1146; review of the 1054 fix,
    // finding F4): `check_acyclic(count)` sized its `incoming` array
    // from `count` and seeded the Kahn queue from it, so a count past
    // the arena length panicked at `self.nodes[node]` ("index out of
    // bounds: len is 1 but index is 1" for a one-node module with
    // count 2) instead of failing closed. The entry guard rejects any
    // count that is not the arena length with `Error::InvalidArgument`.
    let mut module = InfinityModule::new();
    let node = module.push(Inode::Null);
    module.set_root(Some(node));
    // Over-count: the row's probe. Must return Err, never panic.
    let error = module
        .check_acyclic(2)
        .expect_err("check_acyclic(2) on a one-node module must return Err, not panic");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    match error {
        Error::InvalidArgument(msg) => {
            assert_eq!(msg, "count must equal the node count")
        }
        other => panic!("expected Error::InvalidArgument, got {other:?}"),
    }
    // Under-count: count 0 used to return Ok for a one-node module
    // (empty queue, processed == count == 0), a silent wrong answer
    // the same guard closes.
    let error = module
        .check_acyclic(0)
        .expect_err("check_acyclic(0) on a one-node module must return Err");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    // Boundary: the exact count still succeeds on an acyclic module,
    // so the guard does not over-reject -- pinned both literally and
    // via the arena length, so the pin tracks the module.
    module
        .check_acyclic(1)
        .expect("check_acyclic(1) on a one-node acyclic module must succeed");
    let count = module.node_count();
    module
        .check_acyclic(count as u32)
        .expect("check_acyclic(node_count) must succeed");
}

/// Mixed content+annotation cycle (CAND-R2-INF-DEC02-OPT-C-R1-L5, row
/// 1147, finding F5(a)): node A has a content edge to B and B carries a
/// Constraint annotation whose expression is A. B is id 0, A is id 1.
fn mixed_cycle_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let b = module.push(Inode::Null);
    let a = module.push(Inode::Array { elements: vec![b] });
    module.set_root(Some(a));
    module.annotate(
        b,
        AnnotationKind::Constraint {
            source: "mixed-cycle".to_string(),
            expr: a,
        },
    );
    module
}

/// An annotation chain of `edges` edges with every link annotated TWICE
/// with the identical Constraint: the duplicate-annotation shape for
/// finding F5(d), at chain scale.
fn duplicated_chain_module(edges: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut ids = Vec::with_capacity(edges + 1);
    for _ in 0..=edges {
        ids.push(module.push(Inode::Null));
    }
    for i in 0..edges {
        for _ in 0..2 {
            module.annotate(
                ids[i],
                AnnotationKind::Constraint {
                    source: "dup-chain".to_string(),
                    expr: ids[i + 1],
                },
            );
        }
    }
    module.set_root(Some(ids[0]));
    module
}

#[test]
fn dec02_opt_c_r1_l5_mixed_content_annotation_cycle_refused() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L5 (row 1147; review of the 1054 fix,
    // finding F5(a)): a cycle that is a cycle ONLY in the combined graph
    // -- A content->B, B annotation->A. Either edge class on its own is
    // acyclic, so if a sweep ever dropped the content edges (or the
    // annotation edges) the Kahn peel would order both nodes and this
    // module would pass. The refusal pins both edge classes in the sweep.
    // Both nodes are unpeelable, so the report is the lowest unpeeled id:
    // B is id 0, A is id 1.
    let module = mixed_cycle_module();
    let edges = module.edges_including_annotations();
    assert!(
        edges.contains(&(NodeId(0), NodeId(1))),
        "the public edge list must contain the (B, A) content edge"
    );
    assert!(
        edges.contains(&(NodeId(1), NodeId(0))),
        "the public edge list must contain the (A, B) annotation edge"
    );
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("a mixed content+annotation cycle must be refused by validate_structure");
    assert_cycle(&error, 0);
    // The sweep itself, not only the `validate_structure` wrapper.
    let error = module
        .check_acyclic(2)
        .expect_err("check_acyclic must refuse a mixed content+annotation cycle");
    assert_cycle(&error, 0);
}

#[test]
fn dec02_opt_c_r1_l5_self_loop_at_nonzero_id_reports_that_id() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L5 (row 1147; review of the 1054 fix,
    // finding F5(c)): a self-loop is refused wherever it sits, and the
    // report is the loop node's own id -- the 'lowest unpeeled' id -- not
    // 0 and not the arena end. The existing self-loop pin sits at id 0,
    // which cannot tell those apart.
    let mut module = InfinityModule::new();
    let _dummy_0 = module.push(Inode::Null);
    let _dummy_1 = module.push(Inode::Null);
    let node = module.push(Inode::Null);
    assert_eq!(node.0, 2, "the loop node must be id 2");
    module.set_root(Some(node));
    module.annotate(
        node,
        AnnotationKind::Constraint {
            source: "self".to_string(),
            expr: node,
        },
    );
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("a self-loop at id 2 must be refused by validate_structure");
    assert_cycle(&error, 2);
    let error = module
        .check_acyclic(3)
        .expect_err("check_acyclic must refuse a self-loop at id 2");
    assert_cycle(&error, 2);
    // Second variant: loop node at id 1 with a trailing dummy -- the
    // report tracks the loop node, not the lowest arena id.
    let mut module = InfinityModule::new();
    let _dummy_0 = module.push(Inode::Null);
    let node = module.push(Inode::Null);
    let _dummy_2 = module.push(Inode::Null);
    assert_eq!(node.0, 1, "the loop node must be id 1");
    module.set_root(Some(node));
    module.annotate(
        node,
        AnnotationKind::Constraint {
            source: "self".to_string(),
            expr: node,
        },
    );
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("a self-loop at id 1 must be refused by validate_structure");
    assert_cycle(&error, 1);
}

#[test]
fn dec02_opt_c_r1_l5_duplicate_identical_constraint_annotations_stay_balanced() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L5 (row 1147; review of the 1054 fix,
    // finding F5(d)): `annotate` keeps both copies of an identical
    // Constraint, the public edge list deduplicates them to one edge
    // (`edges_including_annotations` sorts and dedups), and the sweeps
    // stay balanced -- every indegree increment from a duplicate edge has
    // exactly one decrement when its subject peels, and a duplicate edge
    // does not grow a node's depth twice. A bookkeeping imbalance would
    // show up here as a false `Cycle` (acyclicity) or a false `Depth`
    // (depth) refusal.
    let mut module = InfinityModule::new();
    let subject = module.push(Inode::Null);
    let other = module.push(Inode::Null);
    module.set_root(Some(subject));
    for _ in 0..2 {
        module.annotate(
            subject,
            AnnotationKind::Constraint {
                source: "dup".to_string(),
                expr: other,
            },
        );
    }
    assert_eq!(
        module.annotations().len(),
        2,
        "both identical annotations are kept in the annotation list"
    );
    assert_eq!(
        module
            .edges_including_annotations()
            .iter()
            .filter(|edge| **edge == (other, subject))
            .count(),
        1,
        "the public edge list holds the identical edge exactly once"
    );
    module
        .validate_structure(u64::MAX, 128)
        .expect("duplicate identical annotations must pass: bookkeeping stays balanced");
    // The same balance at chain scale, at the ceiling: a 127-edge chain
    // with every link duplicated has combined depth 128 and passes, and
    // a 128-edge chain with every link duplicated has combined depth 129
    // and is refused -- the duplicates do not inflate the depth.
    let chained = duplicated_chain_module(127);
    assert_eq!(
        chained.annotations().len(),
        254,
        "every link of the 127-edge chain is annotated twice"
    );
    assert_eq!(
        chained.edges_including_annotations().len(),
        127,
        "the public edge list holds 127 deduplicated edges"
    );
    chained
        .validate_structure(u64::MAX, 128)
        .expect("a 127-edge chain with every link duplicated must pass at 128");
    let chained = duplicated_chain_module(128);
    let error = chained
        .validate_structure(u64::MAX, 128)
        .expect_err("a 128-edge chain with every link duplicated must be refused at 128");
    assert_depth(&error, 128);
}

#[test]
fn dec02_opt_c_r1_l5_default_ceiling_boundary() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L5 (row 1147; review of the 1054 fix,
    // finding F5(e)): the boundary at the DEFAULT ceiling, not only at
    // the caller-supplied 128 pinned by the earlier tests. The default is
    // `Limits::default().max_depth` (4096); a chain of N edges has
    // combined depth N + 1, so the 4095-edge chain (depth 4096) is the
    // last one admitted and the 4096-edge chain (depth 4097) is the
    // first one refused. The ceiling is taken from `Limits` itself,
    // so if the default ever moves this pin moves with it.
    //
    // CAND-R2-INF-DEC02-OPT-C-R1-S8: this boundary is now demonstrated
    // with a CONTENT chain, not an annotation chain. The 1054 version
    // used an annotation chain, which passed at 4096 by the combined
    // rule alone -- but the third IR sweep now refuses any annotation
    // chain past 128 edges with `Error::Limit { kind: "annotation
    // depth", limit: 128 }` regardless of the caller's ceiling, so a
    // 4095-edge annotation chain no longer passes here (pinned below).
    // Content depth still follows the caller's ceiling, so the content
    // chain keeps the exact boundary this test exists to pin.
    let default = Limits::default().max_depth;
    assert_eq!(default, 4096, "Limits::default().max_depth must be 4096");
    let at_ceiling = content_chain_module(4095);
    at_ceiling
        .validate_structure(u64::MAX, default)
        .expect("a 4095-deep content chain (combined depth 4096) must pass at the default ceiling");
    at_ceiling
        .check_depth(default)
        .expect("check_depth must admit a 4095-deep content chain at the default ceiling");
    let past_ceiling = content_chain_module(4096);
    let error = past_ceiling
        .validate_structure(u64::MAX, default)
        .expect_err(
        "a 4096-deep content chain (combined depth 4097) must be refused at the default ceiling",
    );
    assert_depth(&error, default);
    let error = past_ceiling
        .check_depth(default)
        .expect_err("check_depth must refuse a 4096-deep content chain at the default ceiling");
    assert_depth(&error, default);
    // The R1-S8 half of this pin: the annotation chain the 1054 version
    // of this test used no longer passes at the default ceiling at all.
    let error = chain_module(4095)
        .validate_structure(u64::MAX, default)
        .expect_err("a 4095-edge annotation chain must be refused at the default ceiling (R1-S8)");
    assert_annotation_limit(&error);
}

#[test]
fn dec02_opt_c_r1_l5_zero_ceiling_precedence() {
    // CAND-R2-INF-DEC02-OPT-C-R1-L5 (row 1147; review of the 1054 fix,
    // finding F5(f)): the zero-ceiling precedence the row-1143 fix (F1)
    // established. `validate_structure` checks `max_depth == 0` FIRST
    // (src/ir.rs `validate_structure`, before the node-count limit, the
    // width/reference checks, `check_acyclic`, and `check_depth`), so the
    // argument error wins over EVERY module-dependent refusal. The
    // row-1143 test pinned zero-over-`Cycle` only; this pins the rest of
    // the precedence chain from the code: zero over the node-count limit,
    // zero over a dangling node reference, and `check_depth(0)` refusing
    // even an empty module -- zero is a property of the argument, not of
    // the module.
    let mut module = InfinityModule::new();
    for _ in 0..3 {
        module.push(Inode::Null);
    }
    module.set_root(Some(NodeId(0)));
    let error = module
        .validate_structure(0, 0)
        .expect_err("max_depth 0 must be rejected even when max_nodes is also exceeded");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    match error {
        Error::InvalidArgument(msg) => {
            assert_eq!(msg, "max_depth must be non-zero")
        }
        other => panic!("expected Error::InvalidArgument, got {other:?}"),
    }
    // Control: the same module at a non-zero ceiling IS refused with the
    // node-count limit -- the limit the zero check displaced.
    let error = module
        .validate_structure(0, 128)
        .expect_err("control: max_nodes 0 alone must refuse with Limit");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    match error {
        Error::Limit { kind, limit } => {
            assert_eq!(kind, "nodes");
            assert_eq!(limit, 0);
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
    // Zero beats a dangling node reference: an Array over NodeId(99).
    let mut dangling = InfinityModule::new();
    let bad = dangling.push(Inode::Array {
        elements: vec![NodeId(99)],
    });
    dangling.set_root(Some(bad));
    let error = dangling
        .validate_structure(u64::MAX, 0)
        .expect_err("max_depth 0 must be rejected even for a module with a dangling ref");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    match error {
        Error::InvalidArgument(msg) => {
            assert_eq!(msg, "max_depth must be non-zero")
        }
        other => panic!("expected Error::InvalidArgument, got {other:?}"),
    }
    // Control: the dangling ref alone IS refused with NodeRef.
    let error = dangling
        .validate_structure(u64::MAX, 128)
        .expect_err("control: the dangling ref alone must refuse with NodeRef");
    assert_eq!(error.code(), "infinity/node-ref", "{error}");
    match error {
        Error::NodeRef(id) => assert_eq!(id, 99),
        other => panic!("expected Error::NodeRef, got {other:?}"),
    }
    // Zero is a property of the argument, not the module: `check_depth(0)`
    // refuses even an empty module.
    let empty = InfinityModule::new();
    let error = empty
        .check_depth(0)
        .expect_err("check_depth(0) must be rejected even for an empty module");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    match error {
        Error::InvalidArgument(msg) => {
            assert_eq!(msg, "max_depth must be non-zero")
        }
        other => panic!("expected Error::InvalidArgument, got {other:?}"),
    }
}
