//! Regression tests for INF-09: `validate_structure(max_depth=0)` meant
//! "no ceiling" while `Limits::check` rejected 0, and `prepare()` passed
//! 0 — encode ran unbounded while decode refused anything deeper than
//! `Limits::default().max_depth` (4096). W4 proved it with a 5000-deep
//! chain that encoded fine (200,264 bytes) but failed default decode
//! with `infinity/depth`.
//!
//! The fix removes the magic 0: `check_depth(0)` — and therefore
//! `validate_structure(..., 0)` — is `Error::InvalidArgument` (the same
//! message `Limits::check` uses, so one value can never mean two things),
//! and `prepare()` — hence `encode()` — passes
//! `Limits::default().max_depth`, so encode refuses what decode refuses.
//! The `from_active_core` lowering path takes the same ceiling, and
//! `project_root` spells its 4096 as the same named default instead of a
//! literal. The depth ceiling and the INF-06 working-bytes budget agree
//! because both are read off `Limits::default()`: a module at the depth
//! ceiling still fits the working budget, and a module past it is refused
//! before any Kahn pass allocates.

use active_infinity::{
    decode, decode_with, encode, encode_with_limits, hash_image, validate, validate_with,
    DecodeOpts, Error, InfinityModule, Inode, Limits, UnOp,
};

#[path = "deep_chain_image.rs"]
mod deep_chain_image;

/// A unary chain of `depth` nodes: the leaf `Int` is depth `depth`, the
/// root `Unary` depth 1. (W4's INF-09 reproduction used this shape.)
fn chain(depth: u32) -> InfinityModule {
    assert!(depth >= 1, "a chain needs at least the leaf node");
    let mut module = InfinityModule::new();
    let mut cur = module.push(Inode::Int(1));
    for _ in 1..depth {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    module
}

/// Assert `error` is the depth refusal at the default ceiling.
fn assert_depth_refusal(error: &Error) {
    assert_eq!(error.code(), "infinity/depth", "{error}");
    match error {
        Error::Depth { limit } => assert_eq!(
            *limit,
            Limits::default().max_depth,
            "the refusal names the default ceiling"
        ),
        other => panic!("expected Error::Depth, got {other:?}"),
    }
}

#[test]
fn default_max_depth_is_4096() {
    // The named ceiling every leg below assumes. If the default ever
    // moves, the boundary tests move with it through
    // `Limits::default().max_depth`; this pins the value itself.
    assert_eq!(Limits::default().max_depth, 4096);
    assert_eq!(Limits::strict().max_depth, 128);
}

#[test]
fn check_depth_zero_is_an_argument_error() {
    // The old reading: `0` meant "no ceiling" — an empty module passed
    // and a shallow module passed, silently. The new reading: `0` is
    // rejected for every module, exactly as `Limits::check` rejects a
    // zero `max_depth` — the ceiling is a property of the argument, not
    // of the module, so the two can never disagree about what 0 means.
    let empty = InfinityModule::new();
    let error = empty
        .check_depth(0)
        .expect_err("check_depth(0) must be an argument error, even empty");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    assert!(
        error.to_string().contains("max_depth must be non-zero"),
        "{error}"
    );
    let shallow = chain(3);
    let error = shallow
        .validate_structure(u64::MAX, 0)
        .expect_err("validate_structure(..., 0) must be an argument error");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    assert!(
        error.to_string().contains("max_depth must be non-zero"),
        "{error}"
    );
    // The positive side is unchanged: no nodes, no depth fault.
    empty.check_depth(4096).expect("no nodes, no depth fault");
    shallow
        .check_depth(4096)
        .expect("depth 3 under the ceiling");
}

#[test]
fn limits_check_rejects_zero_max_depth() {
    // The other half of the contradiction, pinned so the agreement holds:
    // `Limits::check` already refused 0 before this fix, and still does.
    let limits = Limits {
        max_depth: 0,
        ..Limits::default()
    };
    let error = limits
        .check()
        .expect_err("Limits::check must reject max_depth 0");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
    assert!(
        error.to_string().contains("max_depth must be non-zero"),
        "{error}"
    );
    Limits::default().check().expect("default limits pass");
}

#[test]
fn encode_refuses_a_chain_deeper_than_the_default_ceiling() {
    // W4's reproduction, turned around: the 5000-deep chain (depth 5001)
    // encoded fine before the fix and failed default decode with
    // `infinity/depth`. After the fix encode refuses it first, with the
    // same code and the default ceiling as the limit — so no image
    // `encode()` produces can be one the default decoder refuses.
    let deep = chain(5001);
    let error = encode(&deep).expect_err("encode must refuse depth 5001");
    assert_depth_refusal(&error);
}

#[test]
fn encode_refuses_the_first_chain_past_the_ceiling() {
    // Boundary: depth 4097 is the first depth past the ceiling.
    let past = chain(4097);
    let error = encode(&past).expect_err("encode must refuse depth 4097");
    assert_depth_refusal(&error);
}

#[test]
fn encode_accepts_a_chain_at_the_default_ceiling_and_it_round_trips() {
    // Boundary: depth 4096 is the last depth the ceiling allows, and it
    // must still encode, validate and decode — the fix refuses only what
    // is past the ceiling, it does not shrink the accepted set.
    let at_ceiling = chain(4096);
    let bytes = encode(&at_ceiling).expect("encode must accept depth 4096");
    validate(&bytes).expect("a depth-4096 image validates");
    let decoded = decode(&bytes).expect("a depth-4096 image decodes");
    assert_eq!(decoded.node_count(), 4096);
    assert!(
        decoded.root().is_some(),
        "the round-tripped module keeps a root"
    );
    // Canonical renumbering moves the root id (pre-order from the roots),
    // so the round-trip is compared canonically, not by arena id.
    assert_eq!(decoded, at_ceiling, "encode/decode round-trips canonically");
}

#[test]
fn decode_refuses_a_hand_built_chain_deeper_than_the_ceiling() {
    // The decode half of W4's asymmetry, proved at the wire level without
    // going through `encode()` (which now refuses first): a hand-built
    // 5001-deep `Ref`-chain image is refused by default limits, and the
    // same bytes validate when the caller raises the ceiling — so the
    // refusal is the ceiling, not the bytes.
    let bytes = deep_chain_image::build_ref_chain_image(5001);
    let error = validate(&bytes).expect_err("default limits refuse depth 5001");
    assert_depth_refusal(&error);
    let raised = DecodeOpts {
        limits: Limits {
            max_depth: 100_000,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    validate_with(&bytes, raised).expect("a 5001-deep image validates at a 100k ceiling");
}

#[test]
fn try_structurally_eq_reports_the_depth_refusal() {
    // `prepare()` is the ceiling's enforcement point, and
    // `try_structurally_eq` is its second caller (besides `encode()`):
    // a module past the ceiling is unpreparable, so the comparison
    // reports the refusal instead of silently comparing. (The `==`
    // form falls back to the raw-arena comparison on prepare failure,
    // INF-07, so it still answers `true` for a module against its own
    // clone — only the tri-state form surfaces the error.)
    let deep = chain(5001);
    let error = deep
        .try_structurally_eq(&deep.clone())
        .expect_err("a depth-5001 module is unpreparable");
    assert_depth_refusal(&error);
    let shallow = chain(3);
    assert!(
        shallow
            .try_structurally_eq(&shallow.clone())
            .expect("a shallow module prepares"),
        "a shallow module still compares canonically"
    );
}

#[test]
fn raised_depth_encode_of_a_5001_deep_chain_round_trips_only_with_raised_decode() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F4 (LOW, row 1368): the only record of
    // raised-depth encode was the deleted TEMP probe tests/stepzero_doc1313.rs
    // (row 1313 step zero). This pins the behaviour executably, so a future
    // hard-4096 cap or emission-depth regression cannot ship silently with
    // doc_gate green: a 5001-deep chain encodes under a caller max_depth of
    // 8192, the default decoder still refuses it at 4096, and the raised
    // decoder accepts it.
    let deep = chain(5001);
    let raised = Limits {
        max_depth: 8192,
        ..Limits::default()
    };
    let bytes = encode_with_limits(&deep, raised)
        .expect("a 5001-deep chain fits a caller max_depth of 8192");
    // Boundary pins, both measured live (row-1368 step zero, two runs):
    // the reviewer-measured 200,264-byte image (row 1313) and its content
    // hash (no hash was recorded in the row-1313 records, so this hex is
    // this row's own live measurement, verified deterministic across runs).
    assert_eq!(
        bytes.len(),
        200_264,
        "the 5001-deep chain image is 200,264 bytes"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(&hash_image(&bytes).expect("the 5001-deep image must hash")),
        "957d64d3cbde6290af652649415d7bf99712cd4a52f79f300a6147d62983170d",
        "the 5001-deep chain image hashes to the pinned content hash"
    );
    // The default path still refuses what it refused before: the image is
    // past the default ceiling, so default decode reports Depth at 4096.
    let error = decode(&bytes).expect_err("default decode must refuse depth 5001");
    assert_depth_refusal(&error);
    // The raised path accepts it -- and the round-trip is proved by
    // re-encode, not by `==`: `==` prepares at the default 4096 ceiling
    // (INF-07 fallback), so a past-ceiling module can never compare equal
    // to its own round-trip through `==` (probe 2: eq false,
    // try_structurally_eq Err(Depth { limit: 4096 })). The canonical
    // encoding is deterministic, so identical content re-encodes to
    // identical bytes -- that is the round-trip proof.
    let raised_opts = DecodeOpts {
        limits: raised,
        ..DecodeOpts::default()
    };
    let decoded =
        decode_with(&bytes, raised_opts).expect("a 5001-deep image decodes at a raised ceiling");
    assert_eq!(decoded.node_count(), 5001);
    assert!(
        decoded.root().is_some(),
        "the round-tripped module keeps a root"
    );
    let reencoded = encode_with_limits(&decoded, raised)
        .expect("the decoded module re-encodes at the raised ceiling");
    assert_eq!(
        reencoded, bytes,
        "re-encoding the raised decode reproduces the exact image bytes"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(
            &hash_image(&reencoded).expect("the re-encoded image must hash")
        ),
        "957d64d3cbde6290af652649415d7bf99712cd4a52f79f300a6147d62983170d",
        "the re-encoded image hashes to the same pinned content hash"
    );
}

#[test]
fn raised_depth_round_trip_compares_equal_with_raised_limits() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F4-R1-F1 (LOW, row 1498): the row-1368
    // test proves the raised round-trip by re-encode because no with-limits
    // comparison existed -- `==` prepares at the default 4096 ceiling, so
    // a past-ceiling module can never compare equal to its own round-trip
    // through `==` (probe 2, reproduced live in the row-1498 step zero:
    // `decoded == deep` false under both verify_canonical settings, roots
    // NodeId(5000) vs NodeId(0), try_structurally_eq Err(Depth { limit:
    // 4096 })). `structurally_eq_with_limits` /
    // `try_structurally_eq_with_limits` close that gap: both sides prepare
    // at the caller limits.
    let deep = chain(5001);
    let raised = Limits {
        max_depth: 8192,
        ..Limits::default()
    };
    let bytes = encode_with_limits(&deep, raised)
        .expect("a 5001-deep chain fits a caller max_depth of 8192");
    for verify_canonical in [false, true] {
        let opts = DecodeOpts {
            limits: raised,
            verify_canonical,
            ..DecodeOpts::default()
        };
        let decoded =
            decode_with(&bytes, opts).expect("a 5001-deep image decodes at a raised ceiling");
        assert!(
            decoded.structurally_eq_with_limits(&deep, raised),
            "a past-ceiling module must equal its own raised round-trip at the caller limits (verify_canonical={verify_canonical})"
        );
        assert_eq!(
            decoded.try_structurally_eq_with_limits(&deep, raised),
            Ok(true),
            "the tri-state form must answer Ok(true) for the raised round-trip (verify_canonical={verify_canonical})"
        );
        // The default-ceiling forms are unchanged: `==` still cannot compare
        // past the ceiling, and the tri-state form still reports the refusal.
        assert!(
            decoded != deep,
            "`==` stays default-ceiling-only: the raised round-trip does not compare equal through `==` (verify_canonical={verify_canonical})"
        );
        assert_eq!(
            decoded.try_structurally_eq(&deep),
            Err(Error::Depth { limit: 4096 }),
            "try_structurally_eq at the default ceiling still reports Depth 4096"
        );
    }
    // The new API distinguishes, not just agrees: a different past-ceiling
    // chain is not equal, and the raised API with default limits reproduces
    // the old behaviour -- the limits value, not the method, changes the answer.
    let decoded = decode_with(
        &bytes,
        DecodeOpts {
            limits: raised,
            ..DecodeOpts::default()
        },
    )
    .expect("a 5001-deep image decodes at a raised ceiling");
    assert!(
        !decoded.structurally_eq_with_limits(&chain(5000), raised),
        "a 5000-deep chain is a different module, not the 5001-deep round-trip"
    );
    assert_eq!(
        decoded.try_structurally_eq_with_limits(&deep, Limits::default()),
        Err(Error::Depth { limit: 4096 }),
        "the raised API with default limits still refuses depth 5001"
    );
    // A zero ceiling is an argument error, surfaced by the tri-state form.
    assert_eq!(
        decoded.try_structurally_eq_with_limits(
            &deep,
            Limits {
                max_depth: 0,
                ..Limits::default()
            }
        ),
        Err(Error::InvalidArgument("max_depth must be non-zero")),
        "a zero max_depth is an argument error, not a limit"
    );
    // Control: at the default ceiling the new API agrees with `==`.
    let at_ceiling = chain(4096);
    let bytes4096 = encode(&at_ceiling).expect("a 4096-deep chain encodes at default");
    let dec4096 = decode(&bytes4096).expect("a 4096-deep image decodes at default");
    assert!(
        dec4096.structurally_eq_with_limits(&at_ceiling, Limits::default()),
        "at the default ceiling the raised API agrees with `==`"
    );
    assert!(
        dec4096 == at_ceiling,
        "control: the 4096-deep round-trip compares TRUE"
    );
}
