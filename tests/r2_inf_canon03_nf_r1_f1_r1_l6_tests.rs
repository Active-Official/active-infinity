//! Regression tests for CAND-R2-INF-CANON03-NF-R1-F1-R1-L6 (LOW):
//! test gaps on the shipped path (review of the 961 fix, finding 6).
//!
//! The 961 fix (CAND-CANON03-NF-R1-F1) bounded the encoder three ways --
//! a pre-promotion node ceiling, a total-bytes ceiling, and a fragment
//! scan budget plus fragment-list cap -- and the canonicality proof
//! propagates a spent budget as `infinity/limit`. The ceilings were
//! helper-tested only: deleting the exact-size call left the suite
//! green, no test built more than 4M nodes, the promotion call-site
//! arithmetic was untested, no proof-level test drove a budget `Limit`
//! through `validate`, and the docs' near-budget legitimate control
//! (10k labels and 100 fragments still encode) was untested. These five
//! tests pin each of those seams end to end.
//!
//! The proof test reads a fixture built with a promotion-disabled
//! derivative of this encoder (same method as the Shape B fixture in
//! tests/dialect_version_tests.rs): the derivative stores interpolated
//! secret locators unpromoted, so the image is structurally valid but
//! its decoded module trips the fragment-scan budget when the current
//! encoder re-encodes it. The fixture is current-format, current
//! dialect; its content hash is pinned below.
//!
//! OUT OF SCOPE (recorded, not tested): the F2 round-trip test -- the
//! F2 HIGH is escalated to Bud, not part of this LOW. In particular the
//! fragment-count pass-side test lives at the `promote_secret_locators`
//! level (see `promotion_call_site_allows_exactly_max_fragment_count`
//! in src/canonical.rs), not through `encode`: promoting exactly
//! MAX_FRAGMENT_COUNT fragments appends that many `Secret` nodes, and
//! the resulting image is one the default decoder refuses on node
//! count -- the F2 question, not this cap's.
//!
//! The node-ceiling and fragment-count tests build multi-million-entry
//! shapes; they are fast (seconds) because both refuse before any
//! image is allocated. The at-ceiling node test encodes fully
//! (a ~150 MB image plus a validating re-encode) and is the slow one.

use active_infinity::layout::{Header, DIALECT_HASH_GOLDEN, FORMAT_MAJOR, FORMAT_MINOR};
use active_infinity::{
    decode, decode_with, encode, encode_with_limits, hash_image, validate, validate_with,
    DecodeOpts, Error, InfinityModule, Inode, InterpPart, Limits,
};

/// The proof fixture: a structurally valid 16k x 16k fragment-heavy
/// image from the promotion-disabled derivative encoder (see the module
/// docs). Content hash pinned; any byte change to the fixture fails
/// here first.
const FRAGMENT_SCAN_PROOF_FIXTURE: &[u8] =
    include_bytes!("fixtures/canon03-nf-r1-f1-r1-l6-fragment-scan-proof.ainf");

/// `MAX_FRAGMENT_COUNT` (src/canonical.rs:1787), `1 << 23`: the cap is
/// `pub(crate)`, so the value is spelled out here with its citation.
const MAX_FRAGMENT_COUNT: usize = 1 << 23;

/// `MAX_FRAGMENT_SCAN_BYTES` (src/canonical.rs:1772), `256 << 20`: the
/// fragment-scan budget, spelled out here for the same reason.
const MAX_FRAGMENT_SCAN_BYTES: u64 = 256 << 20;

fn assert_limit(error: &Error, kind: &str, limit: u64) {
    match error {
        Error::Limit {
            kind: got_kind,
            limit: got_limit,
        } => {
            assert_eq!(*got_kind, kind, "limit kind: {error:?}");
            assert_eq!(*got_limit, limit, "limit value: {error:?}");
        }
        other => panic!("expected Error::Limit ({kind}, {limit}); got {other:?}"),
    }
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
}

fn assert_fragment_scan_limit(error: &Error) {
    assert_limit(error, "fragment scan", MAX_FRAGMENT_SCAN_BYTES);
}

/// The lenient options: the migration path that accepts a valid image
/// whose bytes are not the current canonical encoding.
fn lenient() -> DecodeOpts {
    DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    }
}

/// A root array holding `children` distinct `Int` nodes.
fn wide_int_module(children: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut elements = Vec::with_capacity(children);
    for i in 0..children {
        elements.push(module.push(Inode::Int(i as i64)));
    }
    let root = module.push(Inode::Array { elements });
    module.set_root(Some(root));
    module
}

/// One `SecretRef` whose locator `Interpolate` carries `parts` empty
/// literal parts, under a root array. Empty literals keep the shape
/// cheap: the fragment count is what the call-site arithmetic charges,
/// and an empty part clones no heap bytes.
fn fragment_cap_module(parts: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: (0..parts)
            .map(|_| InterpPart::Literal(String::new()))
            .collect(),
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let root = module.push(Inode::Array {
        elements: vec![secret_ref],
    });
    module.set_root(Some(root));
    module
}

/// `fragments` interpolated secrets plus `labels` table labels, none of
/// which contains any fragment. Same shape as `fragment_heavy_module`
/// in tests/perf_budget.rs, with the two dimensions split so the
/// near-budget control can hold 10,000 labels against 100 fragments.
fn near_budget_module(labels: usize, fragments: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut elements = Vec::with_capacity(fragments);
    for i in 0..fragments {
        let name = module.push(Inode::Str(format!("v{i:05}")));
        let interp = module.push(Inode::Interpolate {
            parts: vec![
                InterpPart::Literal(format!("frag-{i:05}-xx")),
                InterpPart::Expr(name),
            ],
        });
        elements.push(module.push(Inode::SecretRef { locator: interp }));
    }
    let mut fields = Vec::with_capacity(labels);
    for i in 0..labels {
        let node = module.push(Inode::Int(i as i64));
        fields.push((format!("lbl-{i:05}-qqqq"), node));
    }
    let secrets = module.push(Inode::Array { elements });
    let table = module.push(Inode::Table { fields });
    let root = module.push(Inode::Table {
        fields: vec![
            ("secrets".to_string(), secrets),
            ("labels".to_string(), table),
        ],
    });
    module.set_root(Some(root));
    module
}

#[test]
fn node_ceiling_refuses_one_node_past_max_nodes_end_to_end() {
    // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6: the pre-promotion node
    // ceiling (src/canonical.rs:571) had no end-to-end test -- no test
    // built more than 4M nodes. One node past the default max_nodes
    // must refuse through `encode` with infinity/limit (kind "nodes"),
    // before `prepare` does any further work. The count check is the
    // first statement of `validate_structure`, so the module needs no
    // other validity: every node is reachable from the root array.
    let max_nodes = Limits::default().max_nodes as usize;
    let module = wide_int_module(max_nodes);
    assert_eq!(
        module.node_count(),
        max_nodes + 1,
        "the probe module must carry one node past the ceiling"
    );
    let error = encode(&module).expect_err("one node past max_nodes must refuse");
    assert_limit(&error, "nodes", max_nodes as u64);
}

#[test]
fn node_ceiling_allows_exactly_max_nodes_end_to_end() {
    // The other side of the same boundary: the ceiling is `>` in
    // `validate_structure` (src/ir.rs:1983), so exactly max_nodes
    // still encodes, validates, and decodes. This also pins `>` against
    // `>=`: a `>=` comparison refuses this module.
    let max_nodes = Limits::default().max_nodes as usize;
    let module = wide_int_module(max_nodes - 1);
    assert_eq!(
        module.node_count(),
        max_nodes,
        "the probe module must carry exactly max_nodes"
    );
    let image = encode(&module).expect("exactly max_nodes must still encode");
    validate(&image).expect("the at-ceiling image must validate");
    let decoded = decode(&image).expect("the at-ceiling image must decode");
    assert_eq!(
        decoded.node_count(),
        max_nodes,
        "the decoded at-ceiling module must carry exactly max_nodes"
    );
}

#[test]
fn fragment_count_call_site_refuses_one_part_past_the_cap() {
    // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6: the promotion call-site
    // arithmetic (src/canonical.rs:2446:
    // `fragments.len() + literals.len() + 1`) was untested -- only the
    // `check_fragment_count` helper was pinned. One interpolation with
    // MAX_FRAGMENT_COUNT literal parts charges cap + 1, so the call
    // site must refuse with infinity/limit (kind "fragment scan",
    // limit MAX_FRAGMENT_COUNT) before pushing any fragment. The `+ 1`
    // is the skeleton: dropping it would let this module pass the
    // check, so this test pins that term too.
    let module = fragment_cap_module(MAX_FRAGMENT_COUNT);
    let error = encode(&module).expect_err("one fragment past the cap must refuse");
    assert_limit(&error, "fragment scan", MAX_FRAGMENT_COUNT as u64);
}

#[test]
fn fragment_count_cap_is_fixed_under_raised_max_parts() {
    // CAND-R2-INF-ENC-02-R3-PERF1-R1-F2 (row 1331): the fragment-scan
    // veto's two constants are fixed, not derived from `Limits`
    // (src/canonical.rs:2204 `MAX_FRAGMENT_SCAN_BYTES`, :2219
    // `MAX_FRAGMENT_COUNT`) -- but the end-to-end cap test above only
    // encodes at the default limits, where `max_parts` (2^22) is
    // itself below the cap, so nothing pinned that raising `max_parts`
    // leaves the cap where it is. One interpolation with
    // MAX_FRAGMENT_COUNT literal parts charges cap + 1; under
    // `max_parts` raised to 2^24 -- a Limits-derived cap (2x
    // `max_parts`, 2^25) would admit it -- the call site must still
    // refuse with infinity/limit (kind "fragment scan", limit
    // MAX_FRAGMENT_COUNT). If the cap were derived, promotion would
    // proceed and the encode would refuse later on a different
    // ceiling instead (the 2^23 appended `Secret` nodes exceed the
    // default `max_nodes` 2^22), so the kind/limit assertion is what
    // fails. Empty literals keep the shape cheap, as in the sibling
    // test: the refusal lands before any image is allocated.
    let module = fragment_cap_module(MAX_FRAGMENT_COUNT);
    let limits = Limits {
        max_parts: 1 << 24,
        ..Limits::default()
    };
    let error = encode_with_limits(&module, limits)
        .expect_err("raised max_parts must still refuse past the fragment cap");
    assert_limit(&error, "fragment scan", MAX_FRAGMENT_COUNT as u64);
}

#[test]
fn near_budget_ten_thousand_labels_and_one_hundred_fragments_still_encode() {
    // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6: the docs' legitimate
    // control (src/canonical.rs:1769-1770: "a module with 10k labels
    // and 100 fragments charges ~30 MB and still encodes") was
    // untested. 10,000 labels x 100 fragments charges about 27 MB
    // per veto pass against the 256 MB shared budget, so the module
    // must encode -- and the image must validate and decode, proving
    // the shape is legitimate, not merely encodable.
    let module = near_budget_module(10_000, 100);
    let image = encode(&module).expect("10k labels and 100 fragments must still encode");
    validate(&image).expect("the near-budget image must validate");
    decode(&image).expect("the near-budget image must decode");
}

#[test]
fn proof_propagates_fragment_scan_limit_not_not_canonical() {
    // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6: no proof-level test that a
    // budget Error::Limit is propagated as infinity/limit rather than
    // NotCanonical. The fixture is structurally valid (lenient
    // validation and decode accept it) but its decoded module trips
    // the fragment-scan budget on re-encode, so the proof must report
    // the budget -- `infinity/limit` (kind "fragment scan", limit
    // MAX_FRAGMENT_SCAN_BYTES) -- and never `infinity/not-canonical`.
    // Before the validate.rs mapping (src/validate.rs:186) the proof
    // reported every re-encode failure as not-canonical.
    let header = Header::parse(FRAGMENT_SCAN_PROOF_FIXTURE).expect("the fixture header parses");
    assert_eq!(
        (header.major, header.minor),
        (FORMAT_MAJOR, FORMAT_MINOR),
        "the fixture is the current format"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN,
        "the fixture carries the current dialect"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(
            &hash_image(FRAGMENT_SCAN_PROOF_FIXTURE).expect("hash the fixture")
        ),
        "5a7e96259fc588ffaf3b6ad32fef8605fba3b68e14b6863274a9e8447e4f5c05",
        "the fixture bytes hash to the pinned content hash"
    );
    validate_with(FRAGMENT_SCAN_PROOF_FIXTURE, lenient())
        .expect("lenient validation must accept the structurally valid fixture");
    let decoded = decode_with(FRAGMENT_SCAN_PROOF_FIXTURE, lenient())
        .expect("lenient decode must accept the structurally valid fixture");
    assert_eq!(
        decoded.node_count(),
        64_003,
        "the fixture holds the 16k x 16k module"
    );
    let error = validate(FRAGMENT_SCAN_PROOF_FIXTURE)
        .expect_err("plain validation must refuse the fixture through the proof");
    assert_fragment_scan_limit(&error);
    let error = decode_with(FRAGMENT_SCAN_PROOF_FIXTURE, DecodeOpts::default())
        .expect_err("default decode must refuse the fixture");
    assert_fragment_scan_limit(&error);
    let error = encode(&decoded)
        .expect_err("re-encoding the decoded fixture must hit the fragment-scan budget");
    assert_fragment_scan_limit(&error);
}
