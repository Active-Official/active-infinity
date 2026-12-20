//! Regression tests for CAND-R2-INF-DEC02-OPT-C-R1-S8 (LOW, defence-in-depth).
//!
//! The absolute 128 annotation-edge ceiling did not apply in
//! `validate_structure` (1054 record section 8, filed per Bud's decision
//! 2026-11-23 ~20:30; NOT a reopening of DEC-02). After the 1054 fix, an
//! annotation chain of more than 128 edges still passed
//! `validate_structure` when the caller passed a ceiling above its
//! combined depth -- proven by RUN 05a
//! (`PROBE chain-200 validate_structure(u64::MAX, 4096): Ok(())`) and
//! pinned by committed test 4 of `tests/r2_inf_dec02_opt_c_tests.rs`).
//! The ceiling was enforced only at encode (`prepare` /
//! `check_annotation_graph`, `canonical.rs`) and at decode
//! (`Validated::check_annotation_depth`, `validate.rs`), so no such
//! module could enter the system through either boundary.
//!
//! The fix adds a third IR sweep, `check_annotation_depth`, mirroring
//! `validate::Validated::check_annotation_depth`: an annotation-only
//! weighted depth over the combined graph (content edges inherit their
//! parent's depth, weight 0; annotation-expression edges add one,
//! weight +1; depth starts at 0, so the 128th edge's target sits at
//! depth 128 and the 129th edge's target would sit at 129 and trips
//! the cap), refusing with `Error::Limit { kind: "annotation depth",
//! limit: 128 }` regardless of `max_depth`. `validate_structure`
//! runs it after `check_depth`, so existing error precedence is
//! preserved: at a caller ceiling the combined depth already exceeds,
//! the `Error::Depth` refusal still wins.
//!
//! ANNOTATION/CONTENT ASYMMETRY (recorded per Bud's decision): the
//! absolute ceiling applies to annotation depth only. Content depth
//! still follows the caller's ceiling -- a 200-deep content chain
//! passes `validate_structure` at 4096, while a 200-edge annotation
//! chain is refused at the same ceiling. The last test pins both
//! halves of that asymmetry, so a future change to either ceiling
//! layer shows up as a test failure instead of a silent drift.
//!
//! This row also updates the 1054 scope pin it supersedes: the
//! chain-200-at-4096 assertion in
//! `tests/r2_inf_dec02_opt_c_tests.rs`
//! (`dec02_opt_c_benign_annotation_chain_still_passes`) now expects
//! the `Error::Limit` refusal, and the in-crate CSR-build count test
//! in `src/ir.rs` now expects three builds per sweep set (one per
//! sweep: `check_acyclic`, `check_depth`, `check_annotation_depth`).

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

/// A content chain of `edges` edges: nested single-element arrays, the
/// leaf a Null node. No annotations at all, so its annotation depth is
/// 0 while its content (combined) depth is `edges + 1`.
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
fn dec02_opt_c_r1_s8_chain_200_refused_at_ceiling_4096() {
    // The row's core case: a 200-edge annotation chain (combined
    // depth 201) is refused by `validate_structure` at the 4096
    // ceiling, where the combined-depth sweep alone would pass it.
    let module = chain_module(200);
    let error = module
        .validate_structure(u64::MAX, 4096)
        .expect_err("a 200-edge annotation chain must be refused at the 4096 ceiling");
    assert_annotation_limit(&error);
    // The sweep itself, not only the `validate_structure` wrapper.
    let error = module
        .check_annotation_depth()
        .expect_err("check_annotation_depth must refuse a 200-edge annotation chain");
    assert_annotation_limit(&error);
}

#[test]
fn dec02_opt_c_r1_s8_chain_200_refused_at_u32_max_ceiling() {
    // Ceiling-independence: the absolute ceiling does not move with
    // the caller's ceiling. Even `u32::MAX` -- the largest ceiling
    // `validate_structure` accepts -- does not admit the chain.
    let module = chain_module(200);
    let error = module
        .validate_structure(u64::MAX, u32::MAX)
        .expect_err("a 200-edge annotation chain must be refused at the u32::MAX ceiling");
    assert_annotation_limit(&error);
}

#[test]
fn dec02_opt_c_r1_s8_chain_128_passes_above_combined_depth() {
    // The exact pass side of the boundary: 128 edges put the last
    // target at annotation depth 128, which the cap admits. The
    // combined depth is 129, so the caller ceiling must exceed it
    // (4096 here) for the combined-depth sweep to pass too.
    let module = chain_module(128);
    module
        .validate_structure(u64::MAX, 4096)
        .expect("a 128-edge annotation chain must pass at a ceiling above its combined depth");
    module
        .check_annotation_depth()
        .expect("check_annotation_depth must pass a 128-edge annotation chain");
}

#[test]
fn dec02_opt_c_r1_s8_chain_129_refused_at_ceiling_4096() {
    // The exact refuse side of the boundary: the 129th edge's target
    // would sit at annotation depth 129 and trips the cap, while the
    // combined depth (130) is far below the caller's 4096 ceiling, so
    // only the absolute ceiling can be refusing here.
    let module = chain_module(129);
    let error = module
        .validate_structure(u64::MAX, 4096)
        .expect_err("a 129-edge annotation chain must be refused at the 4096 ceiling");
    assert_annotation_limit(&error);
    let error = module
        .check_annotation_depth()
        .expect_err("check_annotation_depth must refuse a 129-edge annotation chain");
    assert_annotation_limit(&error);
}

#[test]
fn dec02_opt_c_r1_s8_content_chain_still_follows_caller_ceiling() {
    // The asymmetry pin: content depth follows the caller's ceiling,
    // annotation depth does not. A 200-deep content chain (no
    // annotations, so annotation depth 0) passes at 4096 -- the same
    // ceiling that refuses the 200-edge annotation chain -- and is
    // refused at 128 by the caller's ceiling, with `Error::Depth`.
    let module = content_chain_module(200);
    module
        .validate_structure(u64::MAX, 4096)
        .expect("a 200-deep content chain must pass at the 4096 ceiling");
    module
        .check_annotation_depth()
        .expect("check_annotation_depth must pass a module with no annotations");
    let error = module
        .validate_structure(u64::MAX, 128)
        .expect_err("a 200-deep content chain must be refused at the 128 ceiling");
    assert_depth(&error, 128);
}
