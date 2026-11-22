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

use active_infinity::{AnnotationKind, Error, InfinityModule, Inode};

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
