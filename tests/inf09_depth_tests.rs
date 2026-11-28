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
    DecodeOpts, Error, InfinityModule, Inode, Limits, SecretBytes, UnOp,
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

/// A unary chain of `depth` nodes with a caller-chosen leaf node: the same
/// shape as [`chain`], but the leaf is `leaf` instead of `Int(1)`.
/// Row 1514 gap (3) needs two chains with the SAME raw node count but
/// different content, and gap (4) needs a chain whose leaf is a secret.
fn chain_with_leaf(depth: u32, leaf: Inode) -> InfinityModule {
    assert!(depth >= 1, "a chain needs at least the leaf node");
    let mut module = InfinityModule::new();
    let mut cur = module.push(leaf);
    for _ in 1..depth {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    module
}

/// A unary chain of `depth` nodes whose leaf is a `Secret` holding
/// `secret`: the raised-limit secret case of row 1514 gap (4).
fn secret_chain(depth: u32, secret: &str) -> InfinityModule {
    chain_with_leaf(depth, Inode::Secret(SecretBytes::from(secret)))
}

/// A one-field table holding a secret, the INF-07 `secret_module` shape:
/// a secret-field case (not a secret leaf) under raised limits.
fn secret_table(secret: &str) -> InfinityModule {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::from(secret)));
    let root = module.push(Inode::Table {
        fields: vec![("password".to_string(), secret)],
    });
    module.set_root(Some(root));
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

#[test]
fn bool_fallback_at_zero_limits_and_one_sided_depth_failure() {
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F3 (LOW, row 1514) gap (1):
    // the row-1498 test pins the tri-state form's zero-ceiling error
    // (:337) but never the BOOL form under an error or zero ceiling.
    // The bool form falls back to the raw-arena comparison (`raw_eq`,
    // src/ir.rs:1752-1756), so it must answer from content, not panic
    // and not collapse to false: self/clone is true, a different module
    // is false, and the tri-state form surfaces the error in both cases.
    let zero = Limits {
        max_depth: 0,
        ..Limits::default()
    };
    for module in [chain(3), chain(5001)] {
        assert!(
            module.structurally_eq_with_limits(&module.clone(), zero),
            "at a zero ceiling the bool form falls back to raw_eq: a module equals its own clone"
        );
        assert_eq!(
            module.try_structurally_eq_with_limits(&module.clone(), zero),
            Err(Error::InvalidArgument("max_depth must be non-zero")),
            "the tri-state form surfaces the zero-ceiling argument error"
        );
    }
    // The fallback compares content: a different module is false even
    // at a zero ceiling, so the true above is the clone, not a blanket
    // "unpreparable means equal".
    let deep = chain(5001);
    assert!(
        !deep.structurally_eq_with_limits(&chain(5000), zero),
        "the fallback compares content: a 5001-deep chain is not a 5000-deep chain even at a zero ceiling"
    );
    assert_eq!(
        deep.try_structurally_eq_with_limits(&chain(5000), zero),
        Err(Error::InvalidArgument("max_depth must be non-zero")),
        "the tri-state form surfaces the zero-ceiling error for a different module too"
    );
    // One-sided depth failure in BOTH argument orders, at a ceiling the
    // shallow side fits but the deep side cannot: the tri-state form
    // reports Depth at the CALLER limit (100, not the default 4096),
    // whichever side is deep, and the bool form answers false (raw_eq
    // of different content), never true and never a panic.
    let tight = Limits {
        max_depth: 100,
        ..Limits::default()
    };
    let shallow = chain(3);
    assert_eq!(
        deep.try_structurally_eq_with_limits(&shallow, tight),
        Err(Error::Depth { limit: 100 }),
        "left-deep: the tri-state form reports Depth at the caller limit"
    );
    assert!(
        !deep.structurally_eq_with_limits(&shallow, tight),
        "left-deep: the bool form answers false, not true and not a panic"
    );
    assert_eq!(
        shallow.try_structurally_eq_with_limits(&deep, tight),
        Err(Error::Depth { limit: 100 }),
        "right-deep: the same Depth error, whichever side is deep"
    );
    assert!(
        !shallow.structurally_eq_with_limits(&deep, tight),
        "right-deep: the bool form answers false, not true and not a panic"
    );
    // Control: the tight ceiling itself is not the failure -- a shallow
    // module still compares canonically under it.
    assert_eq!(
        shallow.try_structurally_eq_with_limits(&shallow.clone(), tight),
        Ok(true),
        "a shallow module still compares canonically under the tight ceiling"
    );
}

#[test]
fn raised_limit_calls_are_symmetric_and_right_only_failures_propagate() {
    // Row 1514 gap (2): the row-1498 test only ever calls the raised API
    // as `decoded.<fn>(&deep, raised)` -- the round-trip on the left,
    // the original on the right. Swap the operands: the comparison is
    // symmetric, and a failure that only the RIGHT operand's preparation
    // can produce still propagates (prepare order is left-then-right,
    // src/ir.rs:1774-1775, so a right-only failure is the second prepare
    // failing after the first succeeded).
    let deep = chain(5001);
    let raised = Limits {
        max_depth: 8192,
        ..Limits::default()
    };
    let bytes = encode_with_limits(&deep, raised)
        .expect("a 5001-deep chain fits a caller max_depth of 8192");
    let decoded = decode_with(
        &bytes,
        DecodeOpts {
            limits: raised,
            ..DecodeOpts::default()
        },
    )
    .expect("a 5001-deep image decodes at a raised ceiling");
    // Reversed successful calls: the original against its round-trip.
    assert!(
        deep.structurally_eq_with_limits(&decoded, raised),
        "reversed: the original must equal its own raised round-trip"
    );
    assert_eq!(
        deep.try_structurally_eq_with_limits(&decoded, raised),
        Ok(true),
        "reversed tri-state: Ok(true) for the raised round-trip"
    );
    // Reversed at-ceiling control: the 1498 control has the round-trip
    // on the left; here the original is on the left.
    let at_ceiling = chain(4096);
    let bytes4096 = encode(&at_ceiling).expect("a 4096-deep chain encodes at default");
    let dec4096 = decode(&bytes4096).expect("a 4096-deep image decodes at default");
    assert!(
        at_ceiling.structurally_eq_with_limits(&dec4096, Limits::default()),
        "reversed at-ceiling control: the original equals its round-trip"
    );
    assert_eq!(
        at_ceiling.try_structurally_eq_with_limits(&dec4096, Limits::default()),
        Ok(true),
        "reversed at-ceiling tri-state control"
    );
    // Right-only preparation failure: the left (shallow) prepares fine
    // under the tight ceiling, so the error can only come from the
    // right operand's preparation -- and it propagates unchanged.
    let tight = Limits {
        max_depth: 100,
        ..Limits::default()
    };
    let shallow = chain(3);
    assert_eq!(
        shallow.try_structurally_eq_with_limits(&shallow.clone(), tight),
        Ok(true),
        "control: the left operand prepares fine under the tight ceiling"
    );
    assert_eq!(
        shallow.try_structurally_eq_with_limits(&deep, tight),
        Err(Error::Depth { limit: 100 }),
        "right-only failure: the tri-state form reports the right side's Depth error"
    );
    assert!(
        !shallow.structurally_eq_with_limits(&deep, tight),
        "right-only failure: the bool form answers false"
    );
}

#[test]
fn same_node_count_content_difference_reaches_canonical_comparison() {
    // Row 1514 gap (3): the row-1498 negative case compares the 5001-deep
    // round-trip against chain(5000) -- a DIFFERENT raw node count, so
    // `prepared_eq` (src/ir.rs:1790-1796) can reject it on the very first
    // check (`left_node_count == right_node_count`) before any canonical
    // node is compared. These two modules have the SAME raw node count
    // (5001) and differ only in the leaf value, so the comparison must
    // reach the canonical node comparison to answer false.
    let deep = chain(5001);
    let raised = Limits {
        max_depth: 8192,
        ..Limits::default()
    };
    let bytes = encode_with_limits(&deep, raised)
        .expect("a 5001-deep chain fits a caller max_depth of 8192");
    let decoded = decode_with(
        &bytes,
        DecodeOpts {
            limits: raised,
            ..DecodeOpts::default()
        },
    )
    .expect("a 5001-deep image decodes at a raised ceiling");
    let different_leaf = chain_with_leaf(5001, Inode::Int(2));
    assert_eq!(decoded.node_count(), 5001);
    assert_eq!(different_leaf.node_count(), 5001);
    assert_eq!(
        decoded.try_structurally_eq_with_limits(&different_leaf, raised),
        Ok(false),
        "same node count, different leaf: the canonical comparison must answer Ok(false)"
    );
    assert!(
        !decoded.structurally_eq_with_limits(&different_leaf, raised),
        "same node count, different leaf: the bool form answers false"
    );
    // Control: the helper builds the same shape as `chain` -- the same
    // leaf value compares equal, so the false above is the leaf value,
    // not the helper.
    let same_leaf = chain_with_leaf(5001, Inode::Int(1));
    assert_eq!(
        decoded.try_structurally_eq_with_limits(&same_leaf, raised),
        Ok(true),
        "control: the same leaf value compares Ok(true)"
    );
    // Shallow analogue at default limits: the property is not
    // depth-specific.
    assert_eq!(
        chain(3)
            .try_structurally_eq_with_limits(&chain_with_leaf(3, Inode::Int(2)), Limits::default()),
        Ok(false),
        "shallow: same node count, different leaf is Ok(false) at default limits"
    );
}

#[test]
fn raised_limit_secret_comparison_blinds_secret_content() {
    // Row 1514 gap (4): the shared `node_eq` secret path is covered by
    // the INF-07 tests at default limits, but no test pins the SECRET
    // path under RAISED limits -- a past-ceiling module holding a secret
    // must still compare presence-only (never by secret bytes) when both
    // sides prepare at the caller ceiling.
    let raised = Limits {
        max_depth: 8192,
        ..Limits::default()
    };
    // Deep chains whose leaves are secrets with DIFFERENT bytes: equal
    // by presence only, under raised limits.
    let first = secret_chain(5001, "hunter2");
    let second = secret_chain(5001, "correct-horse-battery-staple");
    assert_eq!(
        first.try_structurally_eq_with_limits(&second, raised),
        Ok(true),
        "different secret bytes compare equal by presence only, under raised limits"
    );
    assert!(
        first.structurally_eq_with_limits(&second, raised),
        "bool form: different secret bytes compare equal under raised limits"
    );
    // A secret is equal only to another secret: the same shape with a
    // plain Int leaf is different, under the same raised limits.
    assert_eq!(
        first.try_structurally_eq_with_limits(&chain(5001), raised),
        Ok(false),
        "a secret leaf is not equal to a plain Int leaf, under raised limits"
    );
    assert!(
        !first.structurally_eq_with_limits(&chain(5001), raised),
        "bool form: a secret leaf is not equal to a plain Int leaf"
    );
    // Secret-FIELD case (a Table holding a secret, the INF-07 shape)
    // under raised limits: different secret bytes still compare equal,
    // and a secret field is still not a plain value.
    let table_a = secret_table("hunter2");
    let table_b = secret_table("correct-horse-battery-staple");
    assert_eq!(
        table_a.try_structurally_eq_with_limits(&table_b, raised),
        Ok(true),
        "secret-field tables with different secrets compare equal under raised limits"
    );
    assert!(
        table_a.structurally_eq_with_limits(&table_b, raised),
        "bool form: secret-field tables with different secrets compare equal"
    );
    let mut plain_table = InfinityModule::new();
    let value = plain_table.push(Inode::Int(1));
    let plain_root = plain_table.push(Inode::Table {
        fields: vec![("password".to_string(), value)],
    });
    plain_table.set_root(Some(plain_root));
    assert_eq!(
        table_a.try_structurally_eq_with_limits(&plain_table, raised),
        Ok(false),
        "a secret field is not equal to a plain Int field, under raised limits"
    );
}
