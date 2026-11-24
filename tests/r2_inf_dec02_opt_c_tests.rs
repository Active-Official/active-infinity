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
//! enforces the CALLER's ceiling over the combined graph. It does NOT
//! enforce the absolute 128 annotation-edge ceiling -- that ceiling lives
//! at the encode boundary (`prepare` / `check_annotation_graph`) and at
//! the decode boundary (`Validated::check_annotation_depth`), exactly as
//! before. So a 200-edge chain still passes `validate_structure` when the
//! caller passes a ceiling above its combined depth (4096 here); the last
//! test pins that deliberately, so a future change to the ceiling layer
//! shows up as a test failure instead of a silent semantic drift.

use active_infinity::{AnnotationKind, Error, InfinityModule, Inode, NodeId};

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

    // Scope pin (see the module header): the absolute 128
    // annotation-edge ceiling is NOT `validate_structure`'s job -- it is
    // enforced at encode (`prepare` / `check_annotation_graph`) and at
    // decode (`Validated::check_annotation_depth`). A 200-edge chain
    // therefore still passes `validate_structure` when the caller
    // passes a ceiling above its combined depth (4096, the default).
    // If that layering ever changes, this assertion fails loudly
    // instead of drifting silently.
    let module = chain_module(200);
    module
        .validate_structure(u64::MAX, 4096)
        .expect("a 200-edge chain passes validate_structure at the 4096 ceiling by design");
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
