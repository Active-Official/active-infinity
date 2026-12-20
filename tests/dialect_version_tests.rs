//! Regression tests for the dialect-version family: INF-03 + BND-F1 + R2-VER-03.
//!
//! The root cause (round 1 INF-03, confirmed by W4; boundary BND-F1, confirmed
//! by W6; round 2 R2-VER-03, confirmed by W16 on Linux + Windows with a
//! cross-platform fixture exchange): `dialect_hash()` baked `FORMAT_MINOR`
//! into the Blake3 preimage, so the minor-acceptance branch in `Header::parse`
//! (and in the stream Begin handler) could never succeed — every image with an
//! older minor necessarily carried an older dialect hash, and `validate`
//! refused it with `DialectMismatch`. The first `FORMAT_MINOR` bump would
//! have bricked every stored 1.0 image, including every object in a `Store`,
//! which had no migration path. At the same time the dialect covered no
//! canonical-form rule, so the three hash-affecting canonical-form changes in
//! 2.4.0/2.4.1/2.4.2 (same day, format still 1.0) silently re-addressed every
//! module with no version signal at all.
//!
//! The fix (format 1.1): the dialect hash covers `FORMAT_MAJOR` plus an
//! explicit `DIALECT_VERSION` (currently 1) plus the canonical-form rules
//! (`DIALECT_CANONICAL_TEXT`) — and no longer covers `FORMAT_MINOR`. The
//! 1.0 dialect (`0x7782_d0ea_5e28_b75d`, the old golden) stays accepted in
//! `validate` and in the stream Begin handler, so stored 1.0 images pass the
//! dialect gate under a 1.1 decoder. They are structurally valid but not
//! canonical under 1.1 (a re-encode writes the 1.1 header), so the migration
//! path is: lenient decode (`verify_canonical: false`) → `encode` → store
//! the 1.1 image. Plain `validate()`/`decode()` still refuse the 1.0 bytes
//! as not-canonical (INF-02: the default proves canonical form) — the
//! refusal now comes from the canonical proof, with a re-encode migration,
//! instead of from a dead dialect gate with no recovery path.
//!
//! The second bump (format 1.2, R2-INF-CANON-01 / INF-UNIT-03 §4.7): the
//! dialect-2 canonical-form rules (`DIALECT_CANONICAL_TEXT` — the framed
//! tie-break plus the subtree-annotation and sharing-structure digests,
//! the 128-edge annotation-depth cap) change the bytes of tied-secret
//! modules, and a named unit that spells a built-in is now refused at the
//! wire and encode boundaries. The 1.1 dialect
//! (`0x23f9_4360_a471_a63e`, the old golden) stays accepted, so stored 1.1
//! images migrate the same way — lenient decode → `encode` → store the 1.2
//! image — except the five classes with no migration path: interleaved
//! annotation chains over 128 edges (refused by both decode modes),
//! images with a named unit spelling a built-in (`infinity/unit-ref`),
//! images whose annotation `Constraint { expr }` closes a cycle with the
//! content graph (refused by both decode modes with `infinity/cycle`),
//! images whose combined content-plus-annotation depth is over 4096
//! (refused by both decode modes with `infinity/depth`; an image at
//! exactly 4096 whose re-encode grows a promoted secret child is in the
//! same class), and images whose annotation key work exceeds 80 MiB
//! (refused by both decode modes with `infinity/limit`, kind
//! `annotation key work`). All five classes
//! require editing the source — a plain rebuild fails, because the
//! current encoder refuses each of these shapes too.
//!
//! The 1.0 fixture is `tests/fixtures/dialect-1_0.ainf`: a 440-byte image
//! produced by the pre-fix encoder (format 1.0, dialect
//! `0x7782_d0ea_5e28_b75d`, content hash
//! `41806302c4828a40906faa93843b3608acbf4028a005b5b0ad9fb1b14c827e56`),
//! a table `{greeting: "hello", answer: 42}` with a separator-containing
//! annotation (`Intent("a|b:c")`, the 2.4.2 tie-break shape).
//!
//! The 1.1 fixture is `tests/fixtures/dialect-1_1.ainf`: a 720-byte image
//! produced by the pre-bump encoder (format 1.1, dialect
//! `0x23f9_4360_a471_a63e`, content hash
//! `b19e9f557859dd75169a698a1187b546f2636090d2ca5ac3c4875b0d16652c3a`),
//! the tied-secret module from `tests/r2_inf_canon_01_tests.rs` p1 (two
//! secret-swapped tables with the same `Intent("same-rule")` annotation).
//! Its dialect-2 migration output is checked in as
//! `tests/fixtures/dialect-2-tied-secret.ainf`.
//!
//! The 1.0 cycle fixture is `tests/fixtures/dialect-1_0-annotation-cycle.ainf`:
//! a 400-byte image produced by the released 2.4.2 encoder (format 1.0,
//! dialect `0x7782_d0ea_5e28_b75d`, content hash
//! `beb04060ca2a2579719a6593dce19addd035f6687a201aca5e5985c539cc4449`),
//! the cycle module `S = Table{x:1}`, `T = Ref(S)`, root `T`,
//! `annotate(S, Constraint{expr:T})`: the annotation edge `S -> T` closes
//! a cycle with the content edge `T -> S`. It has no migration path —
//! both decode modes refuse it with `infinity/cycle`, and the current
//! encoder refuses the same source — so it must be edited, not rebuilt.
//!
//! The 1.0 combined-depth fixture is
//! `tests/fixtures/dialect-1_0-combined-depth.ainf`: a 164,128-byte image
//! produced by the released 2.4.2 encoder (format 1.0, dialect
//! `0x7782_d0ea_5e28_b75d`, content hash
//! `702da314c08b29bb5f8718cdb1f878a6624ae8775e0f15b17fe9b3a16eec879e`),
//! the Shape A module (a depth-4096 chain whose deepest node carries a
//! `Constraint { expr }` to an off-path node): content depth 4096,
//! combined depth 4097. It has no migration path — both decode modes
//! refuse it with `infinity/depth`, and the current encoder refuses the
//! same source — so it must be edited, not rebuilt.
//!
//! The 1.0 annotation-key-work fixture is
//! `tests/fixtures/dialect-1_0-annotation-key-work.ainf`: a 914,816-byte image
//! produced by the released 2.4.2 encoder (format 1.0, dialect
//! `0x7782_d0ea_5e28_b75d`, content hash
//! `9755123ec1f2ab6f6963a29f64686c61df150537868becf9608fc1a0d11956d9`),
//! the key-work module (root `Int(0)`, one shared 900,000-byte `Str`, 200
//! children each with a `Constraint { expr }` to it, two tied `Array`
//! subjects annotated `Intent("same")`): 204 nodes, 202 annotations.
//! It has no migration path — both decode modes and the current encoder
//! refuse it with `infinity/limit`, kind `annotation key work` (limit
//! 80 MiB) — so it must be edited, not rebuilt: consolidate or remove
//! constraint annotations, or reduce the number of tied subjects.
//!
//! The 1.0 Shape B fixture is
//! `tests/fixtures/dialect-1_0-shape-b-exact-4096.ainf`: a 164,088-byte image
//! built with a promotion-disabled derivative of the released 2.4.2
//! encoder (format 1.0, dialect `0x7782_d0ea_5e28_b75d`, content hash
//! `093ef25341e4cf30767503b135c743ee1ac9f3901c976fbbd4e6049b7b733779`),
//! the Shape B module (a depth-4096 chain ending in a `SecretRef` to a
//! literal-only `Interpolate`): content depth exactly 4096. No released
//! encoder emits this image (promotion exists since 1.1.0 and appends
//! the Secret child that makes the encoded depth 4097), so it is
//! foreign/hand-planted, as the follow-up-3 review's own proof image is.
//! It has no migration path — the canonical proof's re-encode grows the
//! promoted secret child, so both decode modes refuse it with
//! `infinity/depth`, and the current encoder refuses the same source —
//! so it must be edited, not rebuilt: move the secret locator out of the
//! deepest node.

use active_infinity::layout::{
    is_accepted_dialect, Header, DIALECT_CANONICAL_TEXT, DIALECT_HASH_GOLDEN,
    DIALECT_HASH_GOLDEN_1_0, DIALECT_HASH_GOLDEN_1_1, DIALECT_UNIT_NAMES_TEXT, DIALECT_VERSION,
    FORMAT_MAJOR, FORMAT_MINOR,
};
use active_infinity::stream::{encode_stream, FrameKind, StreamDecoder};
use active_infinity::{
    decode_with, encode, hash_image, validate, validate_canonical, validate_with, AnnotationKind,
    DecodeOpts, Error, InfinityModule, Inode, InterpPart, UnOp, UnitTag,
};

#[path = "deep_chain_image.rs"]
mod deep_chain_image;

/// The format-1.0 fixture, produced by the pre-fix encoder.
const LEGACY_FIXTURE: &[u8] = include_bytes!("fixtures/dialect-1_0.ainf");

/// The format-1.1 fixture, produced by the pre-bump encoder.
const LEGACY_1_1_FIXTURE: &[u8] = include_bytes!("fixtures/dialect-1_1.ainf");

/// The dialect-2 migration output of the 1.1 fixture: the same tied-secret
/// module encoded by the post-bump encoder.
const DIALECT_2_TIED_SECRET_FIXTURE: &[u8] = include_bytes!("fixtures/dialect-2-tied-secret.ainf");

/// The lenient options: the migration path that accepts a valid image whose
/// bytes are not the current canonical encoding.
fn lenient() -> DecodeOpts {
    DecodeOpts {
        verify_canonical: false,
        ..DecodeOpts::default()
    }
}

fn fixture_module() -> InfinityModule {
    decode_with(LEGACY_FIXTURE, lenient()).expect("the 1.0 fixture decodes leniently")
}

#[test]
fn the_dialect_hash_covers_the_dialect_version_not_the_format_minor() {
    // The dialect is versioned explicitly now; the wire minor is a header
    // field, not a hash input — a future minor bump must not re-address
    // every stored image the way R2-VER-03 proved a 1.1 decoder would.
    assert_eq!(FORMAT_MAJOR, 1);
    assert_eq!(FORMAT_MINOR, 2, "this fix ships format 1.2");
    assert_eq!(DIALECT_VERSION, 2, "the second versioned dialect");
    assert_eq!(
        active_infinity::layout::dialect_hash(),
        DIALECT_HASH_GOLDEN,
        "the current dialect hash is pinned"
    );
    assert_eq!(
        active_infinity::layout::dialect_hash_1_0(),
        DIALECT_HASH_GOLDEN_1_0,
        "the legacy 1.0 dialect recomputes exactly (the old preimage, frozen)"
    );
    assert_ne!(
        DIALECT_HASH_GOLDEN, DIALECT_HASH_GOLDEN_1_1,
        "the 1.2 dialect differs from the 1.1 dialect: the hash changed once, \
         deliberately, with the version bump — never silently in a patch"
    );
    assert_ne!(
        DIALECT_HASH_GOLDEN, DIALECT_HASH_GOLDEN_1_0,
        "the 1.2 dialect differs from the 1.0 dialect"
    );
    assert!(
        DIALECT_CANONICAL_TEXT.contains("canonical:2"),
        "the dialect preimage names the canonical-form rule set it covers"
    );
    assert!(
        is_accepted_dialect(DIALECT_HASH_GOLDEN),
        "current dialect accepted"
    );
    assert!(
        is_accepted_dialect(DIALECT_HASH_GOLDEN_1_1),
        "legacy 1.1 dialect accepted: the migration story"
    );
    assert!(
        is_accepted_dialect(DIALECT_HASH_GOLDEN_1_0),
        "legacy 1.0 dialect accepted: the migration story"
    );
    assert!(!is_accepted_dialect(0), "a zero dialect is refused");
    assert!(
        !is_accepted_dialect(u64::MAX),
        "an unknown dialect is refused"
    );
    assert!(
        !is_accepted_dialect(0x6274_7b54_a51b_638b),
        "the dialect a naive minor-only bump would have produced (W16 probe_dialect_minor11) \
         is refused: it is neither the current nor the legacy dialect"
    );
}

#[test]
fn a_format_1_0_image_is_valid_but_not_canonical_under_1_2() {
    let header = Header::parse(LEGACY_FIXTURE).expect("the 1.0 header parses");
    assert_eq!(
        (header.major, header.minor),
        (1, 0),
        "the fixture is format 1.0"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN_1_0,
        "the fixture carries the legacy 1.0 dialect"
    );
    // The image path accepts the legacy dialect: structural validation passes
    // under the lenient options. Plain `validate()` proves canonical form by
    // default (INF-02), so it refuses the 1.0 bytes as not-canonical — the
    // dialect gate itself is no longer the refusal.
    validate_with(LEGACY_FIXTURE, lenient())
        .expect("a stored 1.0 image still validates structurally");
    let error =
        validate(LEGACY_FIXTURE).expect_err("plain validate() proves canonical form by default");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
    // The migration path: lenient decode, then re-encode to the 1.2 form.
    let module = fixture_module();
    let reencoded = encode(&module).expect("re-encode the migrated module");
    let new_header = Header::parse(&reencoded).expect("the re-encoded header parses");
    assert_eq!((new_header.major, new_header.minor), (1, 2));
    assert_eq!(new_header.dialect_hash, DIALECT_HASH_GOLDEN);
    assert_ne!(
        reencoded, LEGACY_FIXTURE,
        "re-encoding re-addresses the module once, deliberately: the header carries the new dialect"
    );
    validate_canonical(&reencoded, Default::default())
        .expect("the re-encoded image is canonical under 1.2");
    // But the 1.0 bytes themselves are not the 1.2 canonical encoding, so the
    // canonical proof refuses them — with the explicit re-encode migration,
    // not a dead dialect gate.
    let error = validate_canonical(LEGACY_FIXTURE, Default::default())
        .expect_err("a 1.0 image is not canonical under 1.2");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
    let error = decode_with(LEGACY_FIXTURE, DecodeOpts::default())
        .expect_err("default decode proves canonical form, so it refuses the 1.0 bytes");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
}

#[test]
fn a_format_1_2_image_round_trips() {
    let mut module = InfinityModule::new();
    let greeting = module.push(Inode::Str("hello".into()));
    let answer = module.push(Inode::Int(42));
    let table = module.push(Inode::Table {
        fields: vec![("greeting".into(), greeting), ("answer".into(), answer)],
    });
    module.set_root(Some(table));
    let image = encode(&module).expect("encode");
    let header = Header::parse(&image).expect("parse");
    assert_eq!((header.major, header.minor), (1, 2));
    assert_eq!(header.dialect_hash, DIALECT_HASH_GOLDEN);
    validate(&image).expect("a 1.2 image validates");
    validate_canonical(&image, Default::default()).expect("a 1.2 image is canonical");
    let decoded = active_infinity::decode(&image).expect("a 1.2 image decodes by default");
    assert_eq!(decoded, module);
    assert_eq!(encode(&decoded).expect("re-encode"), image);
}

#[test]
fn a_stream_begin_with_the_legacy_dialect_is_accepted() {
    // The W16 proof shape, inverted: a 1.0 Begin over 1.2 section bodies must
    // now be accepted by the 1.2 decoder, and the image and stream paths must
    // agree (both accept). The reassembled image is regenerated with the
    // current header, so the generation is a 1.2 image.
    let module = fixture_module();
    let mut frames = encode_stream(&module, 4096).expect("stream frames");
    assert_eq!(frames[0].kind, FrameKind::Begin);
    assert_eq!(frames[0].payload.len(), 24);
    // Rewrite the Begin to the 1.0 producer's values: minor 0, legacy dialect.
    frames[0].payload[2..4].copy_from_slice(&0u16.to_le_bytes());
    frames[0].payload[8..16].copy_from_slice(&DIALECT_HASH_GOLDEN_1_0.to_le_bytes());
    let mut decoder = StreamDecoder::new();
    decoder
        .push(&frames[0])
        .expect("Begin with minor 0 + legacy dialect");
    for frame in &frames[1..] {
        decoder.push(frame).expect("the rest of the generation");
    }
    let streamed = decoder.finish().expect("the generation completes");
    let header = Header::parse(&streamed.image).expect("the reassembled header parses");
    assert_eq!((header.major, header.minor), (1, 2));
    assert_eq!(header.dialect_hash, DIALECT_HASH_GOLDEN);
    validate_canonical(&streamed.image, Default::default())
        .expect("the reassembled image is canonical under 1.2");
}

#[test]
fn a_stream_begin_with_an_unknown_dialect_or_future_minor_is_refused() {
    let module = fixture_module();
    let frames = encode_stream(&module, 4096).expect("stream frames");
    // Unknown dialect, current minor: the dialect gate still refuses.
    let mut bad_dialect = frames[0].clone();
    bad_dialect.payload[8..16].copy_from_slice(&0xdead_beef_cafe_f00du64.to_le_bytes());
    let mut decoder = StreamDecoder::new();
    let error = decoder
        .push(&bad_dialect)
        .expect_err("an unknown dialect is refused at Begin");
    assert_eq!(error.code(), "infinity/dialect", "{error:?}");
    // Future minor, current dialect: the minor gate still refuses.
    let mut future_minor = frames[0].clone();
    future_minor.payload[2..4].copy_from_slice(&(FORMAT_MINOR + 1).to_le_bytes());
    let mut decoder = StreamDecoder::new();
    let error = decoder
        .push(&future_minor)
        .expect_err("a future minor is refused at Begin");
    assert_eq!(error.code(), "infinity/version-minor", "{error:?}");
    // The Begin frame's dialect word is read through the same acceptance set
    // as the image path: a raw frame carrying the legacy dialect is accepted.
    let mut legacy = frames[0].clone();
    legacy.payload[2..4].copy_from_slice(&0u16.to_le_bytes());
    legacy.payload[8..16].copy_from_slice(&DIALECT_HASH_GOLDEN_1_0.to_le_bytes());
    let mut decoder = StreamDecoder::new();
    decoder
        .push(&legacy)
        .expect("a legacy-dialect Begin is accepted on its own");
}

#[test]
fn a_format_1_1_image_is_valid_but_not_canonical_under_1_2() {
    let header = Header::parse(LEGACY_1_1_FIXTURE).expect("the 1.1 header parses");
    assert_eq!(
        (header.major, header.minor),
        (1, 1),
        "the fixture is format 1.1"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN_1_1,
        "the fixture carries the legacy 1.1 dialect"
    );
    // The image path accepts the legacy dialect: structural validation passes
    // under the lenient options. Plain `validate()` proves canonical form by
    // default (INF-02), so it refuses the 1.1 bytes as not-canonical — the
    // dialect gate itself is no longer the refusal.
    validate_with(LEGACY_1_1_FIXTURE, lenient())
        .expect("a stored 1.1 image still validates structurally");
    let error = validate(LEGACY_1_1_FIXTURE)
        .expect_err("plain validate() proves canonical form by default");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
    // The migration path: lenient decode, then re-encode to the 1.2 form.
    // The re-encoded bytes are the checked-in dialect-2 vector for the same
    // tied-secret module — migration output and canonical vector agree.
    let module =
        decode_with(LEGACY_1_1_FIXTURE, lenient()).expect("the 1.1 fixture decodes leniently");
    let reencoded = encode(&module).expect("re-encode the migrated module");
    let new_header = Header::parse(&reencoded).expect("the re-encoded header parses");
    assert_eq!((new_header.major, new_header.minor), (1, 2));
    assert_eq!(new_header.dialect_hash, DIALECT_HASH_GOLDEN);
    assert_eq!(
        reencoded, DIALECT_2_TIED_SECRET_FIXTURE,
        "the migration output is the checked-in dialect-2 vector, byte for byte"
    );
    validate_canonical(&reencoded, Default::default())
        .expect("the re-encoded image is canonical under 1.2");
    // But the 1.1 bytes themselves are not the 1.2 canonical encoding, so the
    // canonical proof refuses them — with the explicit re-encode migration,
    // not a dead dialect gate.
    let error = validate_canonical(LEGACY_1_1_FIXTURE, Default::default())
        .expect_err("a 1.1 image is not canonical under 1.2");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
    let error = decode_with(LEGACY_1_1_FIXTURE, DecodeOpts::default())
        .expect_err("default decode proves canonical form, so it refuses the 1.1 bytes");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
}

#[test]
fn the_dialect_2_preimage_text_is_pinned_verbatim() {
    assert_eq!(
        DIALECT_CANONICAL_TEXT,
        "canonical:2;roots-content-order;bindings-by-name;ties-framed-render+length-prefixed-redacted-annotation-parts+subtree-annotation-digest+sharing-structure-digest;annotation-depth-max-128;enum-members-sorted;blob-key-hash+size+payload-presence;blob-sort-hash+size;blob-merge-adjacent-identical-records;blob-ties-first-occurrence",
        "the dialect preimage is a frozen descriptor: any change is a dialect bump, never a silent edit"
    );
}

#[test]
fn the_checked_in_dialect_2_tied_secret_vector_is_canonical() {
    let header = Header::parse(DIALECT_2_TIED_SECRET_FIXTURE).expect("the dialect-2 header parses");
    assert_eq!((header.major, header.minor), (1, 2));
    assert_eq!(header.dialect_hash, DIALECT_HASH_GOLDEN);
    validate(DIALECT_2_TIED_SECRET_FIXTURE).expect("the dialect-2 vector validates");
    validate_canonical(DIALECT_2_TIED_SECRET_FIXTURE, Default::default())
        .expect("the dialect-2 vector is canonical");
    let module =
        active_infinity::decode(DIALECT_2_TIED_SECRET_FIXTURE).expect("the vector decodes");
    assert_eq!(
        encode(&module).expect("re-encode"),
        DIALECT_2_TIED_SECRET_FIXTURE,
        "the vector is a fixed point"
    );
}

#[test]
fn a_legacy_1_1_interleaved_chain_over_128_edges_is_not_resurrected() {
    // The hand-built 129-level interleaved image (see
    // `tests/deep_chain_image.rs`) carries the current dialect; rewrite its
    // header to the legacy 1.1 dialect (minor 1, 1.1 dialect hash) and
    // re-stamp the content hash. Legacy acceptance passes the dialect gate,
    // but the annotation-depth sweep runs before the canonical proof, so
    // lenient decode still refuses it — the >128-edge class has no
    // migration path (see `DIALECT_HASH_GOLDEN_1_1` docs).
    let mut image = deep_chain_image::build_interleaved_chain_image(129);
    image[6..8].copy_from_slice(&1u16.to_le_bytes());
    image[48..56].copy_from_slice(&DIALECT_HASH_GOLDEN_1_1.to_le_bytes());
    image[16..48].copy_from_slice(&[0u8; 32]);
    let hash = hash_image(&image).expect("hash the rewritten image");
    image[16..48].copy_from_slice(&hash);
    let header = Header::parse(&image).expect("the rewritten header parses");
    assert_eq!((header.major, header.minor), (1, 1));
    assert_eq!(header.dialect_hash, DIALECT_HASH_GOLDEN_1_1);
    // Same 1 MiB thread as the p21 shape: the refusal runs before the
    // canonical proof, so the re-encode never runs.
    let image_for_lenient = image.clone();
    let result = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || decode_with(&image_for_lenient, lenient()))
        .expect("the 1 MiB thread must spawn")
        .join()
        .expect("the 1 MiB thread must not abort");
    match result {
        Err(active_infinity::error::Error::Limit { kind, limit }) => {
            assert_eq!(
                kind, "annotation depth",
                "the legacy 1.1 chain must refuse on the annotation depth, not {kind}"
            );
            assert_eq!(limit, 128);
        }
        other => panic!("expected the annotation-depth limit, got {other:?}"),
    }
}

// R2-INF-CANON-01 dialect-bump follow-up F3 (MEDIUM): the legacy fixtures
// carry no units, so the new rule (INF-UNIT-03 §4.7) had no legacy-image
// regression coverage. The minimal unit module — one `Int(42)` plus one
// `Quantity` whose named unit is the only heap string — so patching the
// unit name has exactly one occurrence and cannot break heap sortedness.
fn named_unit_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let number = module.push(Inode::Int(42));
    let quantity = module.push(Inode::Quantity {
        value: number,
        unit: UnitTag::Named("widgets".to_string()),
    });
    module.set_root(Some(quantity));
    module
}

/// The 1.2 image of `named_unit_module`, rewritten to the legacy 1.1
/// header (minor 1, 1.1 dialect hash) and re-stamped, next to the original
/// 1.2 bytes the migration must reproduce.
fn legacy_1_1_unit_image() -> (Vec<u8>, Vec<u8>) {
    let module = named_unit_module();
    let image = encode(&module).expect("the unit module encodes");
    let mut legacy = image.clone();
    legacy[6..8].copy_from_slice(&1u16.to_le_bytes());
    legacy[48..56].copy_from_slice(&DIALECT_HASH_GOLDEN_1_1.to_le_bytes());
    legacy[16..48].copy_from_slice(&[0u8; 32]);
    let hash = hash_image(&legacy).expect("hash the rewritten image");
    legacy[16..48].copy_from_slice(&hash);
    (legacy, image)
}

#[test]
fn a_format_1_1_image_with_a_named_unit_migrates_to_1_2() {
    let (legacy, image) = legacy_1_1_unit_image();
    let header = Header::parse(&legacy).expect("the rewritten header parses");
    assert_eq!((header.major, header.minor), (1, 1));
    assert_eq!(header.dialect_hash, DIALECT_HASH_GOLDEN_1_1);
    // The image path accepts the legacy dialect: structural validation
    // passes under the lenient options, and lenient decode recovers the
    // module — the named unit is an ordinary name, so the new rule does
    // not block its migration.
    validate_with(&legacy, lenient())
        .expect("a stored 1.1 unit image still validates structurally");
    let module = decode_with(&legacy, lenient()).expect("the 1.1 unit image decodes leniently");
    assert_eq!(module, named_unit_module());
    let reencoded = encode(&module).expect("re-encode the migrated module");
    assert_eq!(
        reencoded, image,
        "the migration output is the 1.2 encoding of the same module, byte for byte"
    );
    // Plain `validate()` still proves canonical form, so it refuses the
    // 1.1 bytes as not-canonical — the same shape as the fixture test.
    let error = validate(&legacy).expect_err("plain validate() proves canonical form by default");
    assert_eq!(error.code(), "infinity/not-canonical", "{error:?}");
}

#[test]
fn a_format_1_1_image_with_a_named_unit_spelling_a_builtin_is_refused() {
    let (mut legacy, _) = legacy_1_1_unit_image();
    // The unit name is the only heap string, so the patch has exactly one
    // occurrence; assert it, so a stray occurrence fails loudly instead of
    // silently testing the wrong bytes.
    let occurrences: Vec<usize> = legacy
        .windows(b"widgets".len())
        .enumerate()
        .filter(|(_, w)| *w == b"widgets")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        occurrences.len(),
        1,
        "the unit name must occur exactly once in the 1.1 image; found at {occurrences:?}"
    );
    legacy[occurrences[0]..occurrences[0] + b"seconds".len()].copy_from_slice(b"seconds");
    // The 1.1 header is untouched, so the dialect gate passes — the new
    // unit rule refuses the image in both lenient paths.
    let error = decode_with(&legacy, lenient())
        .expect_err("a 1.1 image whose named unit spells a built-in must not decode");
    assert_eq!(error.code(), "infinity/unit-ref", "{error:?}");
    let error = validate_with(&legacy, lenient())
        .expect_err("a 1.1 image whose named unit spells a built-in must not validate");
    assert_eq!(error.code(), "infinity/unit-ref", "{error:?}");
}

#[test]
fn a_stream_begin_with_the_legacy_1_1_dialect_is_accepted() {
    // The 1.0 Begin test covers minor 0 + the 1.0 dialect; this covers
    // minor 1 + the 1.1 dialect, so both legacy acceptance paths are
    // pinned. The reassembled image is regenerated with the current
    // header, so the generation is a 1.2 image.
    let module = named_unit_module();
    let mut frames = encode_stream(&module, 4096).expect("stream frames");
    assert_eq!(frames[0].kind, FrameKind::Begin);
    assert_eq!(frames[0].payload.len(), 24);
    // Rewrite the Begin to the 1.1 producer's values: minor 1, 1.1 dialect.
    frames[0].payload[2..4].copy_from_slice(&1u16.to_le_bytes());
    frames[0].payload[8..16].copy_from_slice(&DIALECT_HASH_GOLDEN_1_1.to_le_bytes());
    let mut decoder = StreamDecoder::new();
    decoder
        .push(&frames[0])
        .expect("Begin with minor 1 + the 1.1 dialect");
    for frame in &frames[1..] {
        decoder.push(frame).expect("the rest of the generation");
    }
    let streamed = decoder.finish().expect("the generation completes");
    let header = Header::parse(&streamed.image).expect("the reassembled header parses");
    assert_eq!((header.major, header.minor), (1, 2));
    assert_eq!(header.dialect_hash, DIALECT_HASH_GOLDEN);
    validate_canonical(&streamed.image, Default::default())
        .expect("the reassembled image is canonical under 1.2");
    let decoded = active_infinity::decode(&streamed.image).expect("the reassembled image decodes");
    assert_eq!(decoded, module);
}

#[test]
fn the_dialect_2_preimage_unit_names_text_is_pinned_verbatim() {
    // R2-INF-CANON-01 dialect-bump follow-up F5 (MEDIUM): the dialect
    // preimage commits to the built-in name spelling table, so the
    // fragment is a frozen descriptor like DIALECT_CANONICAL_TEXT — any
    // change is a dialect bump, never a silent edit. The §5.2 table
    // comparison in tests/doc_gate.rs proves the fragment matches the
    // spec and the `UnitTag::name()` table; this test pins the literal.
    assert_eq!(
        DIALECT_UNIT_NAMES_TEXT,
        "units:0=nanoseconds;1=microseconds;2=milliseconds;3=seconds;4=minutes;5=hours;6=days;7=weeks;8=bytes;9=kibibytes;10=mebibytes;11=gibibytes;12=tebibytes;13=pebibytes;14=exbibytes;15=kilobytes;16=megabytes;17=gigabytes;18=terabytes;19=per-second;20=per-minute;21=per-hour;22=requests-per-second;23=requests-per-minute;24=requests-per-hour;25=percent;26=hertz;27=kilohertz;28=megahertz;29=gigahertz;30=terahertz;31=bits;32=kilobits;33=megabits;34=gigabits;35=bits-per-second;36=kilobits-per-second;37=megabits-per-second;38=gigabits-per-second;39=megabytes-per-second;40=tokens;41=kilo-tokens;42=mega-tokens;43=tokens-per-second;44=flops;45=teraflops;46=petaflops;47=pascal;48=bar;49=psi;50=volts;51=amperes;52=watts;53=joules;54=kilowatt-hours;55=newtons;56=degrees;57=radians;58=rpm;59=meters;60=kilometers;61=kilograms;62=grams;63=kelvin;64=celsius;65=fahrenheit;66=decibel",
        "the dialect preimage's unit-names fragment is a frozen descriptor: any change is a dialect bump, never a silent edit"
    );
}

/// The 1.0 cycle fixture, produced by the released 2.4.2 encoder.
const LEGACY_1_0_CYCLE_FIXTURE: &[u8] =
    include_bytes!("fixtures/dialect-1_0-annotation-cycle.ainf");

/// The F2 cycle module: S = Table{x:1}, T = Ref(S), root T,
/// annotate(S, Constraint{expr:T}).
fn annotation_cycle_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let x = module.push(Inode::Int(1));
    let s = module.push(Inode::Table {
        fields: vec![("x".into(), x)],
    });
    let t = module.push(Inode::Ref(s));
    module.set_root(Some(t));
    module.annotate(
        s,
        AnnotationKind::Constraint {
            source: "true".to_string(),
            expr: t,
        },
    );
    module
}

#[test]
fn a_format_1_0_image_with_a_combined_content_and_annotation_cycle_is_refused() {
    // R2-INF-CANON-01 dialect-bump follow-up 2 F2 (MEDIUM): a released
    // 2.4.2 encoder could produce a canonical 1.0 image whose annotation
    // `Constraint { expr }` closes a cycle with the content graph. Both
    // decode modes refuse it with `infinity/cycle` — the cycle check runs
    // before any migration can start — and the current encoder refuses the
    // same source, so the image must be EDITED (remove or re-point the
    // annotation), not rebuilt from source.
    let header = Header::parse(LEGACY_1_0_CYCLE_FIXTURE).expect("the 1.0 header parses");
    assert_eq!(
        (header.major, header.minor),
        (1, 0),
        "the fixture is format 1.0"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN_1_0,
        "the fixture carries the legacy 1.0 dialect"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(
            &hash_image(LEGACY_1_0_CYCLE_FIXTURE).expect("hash the fixture")
        ),
        "beb04060ca2a2579719a6593dce19addd035f6687a201aca5e5985c539cc4449",
        "the fixture bytes hash to the pinned 2.4.2 content hash"
    );
    let error = validate_with(LEGACY_1_0_CYCLE_FIXTURE, lenient())
        .expect_err("lenient validation must refuse the cyclic 1.0 image");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
    let error = validate(LEGACY_1_0_CYCLE_FIXTURE)
        .expect_err("plain validation must refuse the cyclic 1.0 image");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
    let error = decode_with(LEGACY_1_0_CYCLE_FIXTURE, lenient())
        .expect_err("lenient decode must refuse the cyclic 1.0 image");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
    let error = decode_with(LEGACY_1_0_CYCLE_FIXTURE, DecodeOpts::default())
        .expect_err("default decode must refuse the cyclic 1.0 image");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
    // And the current encoder refuses the same source, so no re-encode
    // migration exists: the annotation must be edited, not rebuilt.
    let error = encode(&annotation_cycle_module())
        .expect_err("the current encoder must refuse the cyclic source");
    assert_eq!(error.code(), "infinity/cycle", "{error:?}");
}

/// The 1.0 combined-depth fixture, produced by the released 2.4.2 encoder.
const LEGACY_1_0_DEPTH_FIXTURE: &[u8] = include_bytes!("fixtures/dialect-1_0-combined-depth.ainf");

/// The F1 Shape A module: a depth-4096 chain whose deepest node carries a
/// `Constraint` expr to an off-path node (content depth 4096, combined
/// depth 4097). Same construction as the fixture builder.
fn combined_depth_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let leaf = module.push(Inode::Int(1));
    let mut cur = leaf;
    for _ in 1..4096 {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    let off_path = module.push(Inode::Int(7));
    module.annotate(
        leaf,
        AnnotationKind::Constraint {
            source: "true".to_string(),
            expr: off_path,
        },
    );
    module
}

#[test]
fn a_format_1_0_image_with_a_combined_depth_over_the_ceiling_is_refused() {
    // R2-INF-CANON-01 dialect-bump follow-up 3 F1 (HIGH): a released
    // 2.4.2 encoder could produce a canonical 1.0 image whose annotation
    // `Constraint { expr }` pushes the combined depth one past the
    // ceiling (content depth 4096, combined depth 4097). Both decode
    // modes refuse it with `infinity/depth` -- the depth check runs
    // before any migration can start -- and the current encoder refuses
    // the same source, so the image must be EDITED (shorten the chain,
    // move the annotation to a shallower subject, or move the secret
    // locator out of the deepest node), not rebuilt from source.
    let header = Header::parse(LEGACY_1_0_DEPTH_FIXTURE).expect("the 1.0 header parses");
    assert_eq!(
        (header.major, header.minor),
        (1, 0),
        "the fixture is format 1.0"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN_1_0,
        "the fixture carries the legacy 1.0 dialect"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(
            &hash_image(LEGACY_1_0_DEPTH_FIXTURE).expect("hash the fixture")
        ),
        "702da314c08b29bb5f8718cdb1f878a6624ae8775e0f15b17fe9b3a16eec879e",
        "the fixture bytes hash to the pinned 2.4.2 content hash"
    );
    let error = validate_with(LEGACY_1_0_DEPTH_FIXTURE, lenient())
        .expect_err("lenient validation must refuse the over-ceiling 1.0 image");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
    let error = validate(LEGACY_1_0_DEPTH_FIXTURE)
        .expect_err("plain validation must refuse the over-ceiling 1.0 image");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
    let error = decode_with(LEGACY_1_0_DEPTH_FIXTURE, lenient())
        .expect_err("lenient decode must refuse the over-ceiling 1.0 image");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
    let error = decode_with(LEGACY_1_0_DEPTH_FIXTURE, DecodeOpts::default())
        .expect_err("default decode must refuse the over-ceiling 1.0 image");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
    // And the current encoder refuses the same source, so no re-encode
    // migration exists: the source must be edited, not rebuilt.
    let error = encode(&combined_depth_module())
        .expect_err("the current encoder must refuse the over-ceiling source");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
}

/// The 1.0 annotation-key-work fixture, produced by the released 2.4.2 encoder.
const LEGACY_1_0_KEY_WORK_FIXTURE: &[u8] =
    include_bytes!("fixtures/dialect-1_0-annotation-key-work.ainf");

/// The F1 key-work module: root `Int(0)`, one shared 900,000-byte `Str`,
/// 200 children each with a `Constraint { expr }` to it, two tied `Array`
/// subjects (the same 200 children) annotated `Intent("same")`.
/// Same construction as the fixture builder.
fn key_work_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(0));
    let shared = module.push(Inode::Str("x".repeat(900_000)));
    let mut children = Vec::with_capacity(200);
    for i in 0..200 {
        let child = module.push(Inode::Int(i));
        module.annotate(
            child,
            AnnotationKind::Constraint {
                source: "true".to_string(),
                expr: shared,
            },
        );
        children.push(child);
    }
    for _ in 0..2 {
        let array = module.push(Inode::Array {
            elements: children.clone(),
        });
        module.annotate(array, AnnotationKind::Intent("same".to_string()));
    }
    module.set_root(Some(root));
    module
}

/// Assert `error` is the annotation-key-work refusal at the 80 MiB budget
/// (`MAX_KEY_WORK_BYTES`, a fixed const, not a `Limits` field -- there is
/// no operator escape).
fn assert_key_work_refusal(error: &Error) {
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    match error {
        Error::Limit { kind, limit } => {
            assert_eq!(
                *kind, "annotation key work",
                "the refusal names the key-work budget"
            );
            assert_eq!(*limit, 80 << 20, "the refusal names the 80 MiB budget");
        }
        other => panic!("expected Error::Limit, got {other:?}"),
    }
}

#[test]
fn a_format_1_0_image_with_annotation_key_work_over_the_budget_is_refused() {
    // R2-INF-CANON-01 dialect-bump follow-up 4 F1 (HIGH): a released
    // 2.4.2 encoder could produce a canonical 1.0 image whose 200
    // constraint expressions to one shared 900 KB string charge 200 x
    // ~900 KB against the 80 MiB key-work budget. The budget is a fixed
    // const, not a `Limits` field, so there is no operator escape -- and
    // none of the four documented classes applied, so the operator had no
    // edit to make. The lenient modes accept the image (it is
    // structurally valid), but the default modes and the current encoder
    // refuse it with `infinity/limit`, kind `annotation key work`.
    let header = Header::parse(LEGACY_1_0_KEY_WORK_FIXTURE).expect("the 1.0 header parses");
    assert_eq!(
        (header.major, header.minor),
        (1, 0),
        "the fixture is format 1.0"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN_1_0,
        "the fixture carries the legacy 1.0 dialect"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(
            &hash_image(LEGACY_1_0_KEY_WORK_FIXTURE).expect("hash the fixture")
        ),
        "9755123ec1f2ab6f6963a29f64686c61df150537868becf9608fc1a0d11956d9",
        "the fixture bytes hash to the pinned 2.4.2 content hash"
    );
    validate_with(LEGACY_1_0_KEY_WORK_FIXTURE, lenient())
        .expect("lenient validation must accept the structurally valid 1.0 image");
    let decoded = decode_with(LEGACY_1_0_KEY_WORK_FIXTURE, lenient())
        .expect("lenient decode must accept the structurally valid 1.0 image");
    assert_eq!(
        decoded.node_count(),
        204,
        "the fixture holds the 204-node key-work module"
    );
    let error = validate(LEGACY_1_0_KEY_WORK_FIXTURE)
        .expect_err("plain validation must refuse the over-budget 1.0 image");
    assert_key_work_refusal(&error);
    let error = decode_with(LEGACY_1_0_KEY_WORK_FIXTURE, DecodeOpts::default())
        .expect_err("default decode must refuse the over-budget 1.0 image");
    assert_key_work_refusal(&error);
    // And the current encoder refuses the same source, so no re-encode
    // migration exists: the source must be edited, not rebuilt.
    let error = encode(&key_work_module())
        .expect_err("the current encoder must refuse the over-budget source");
    assert_key_work_refusal(&error);
}

/// The 1.0 Shape B fixture, built with a promotion-disabled derivative of
/// the released 2.4.2 encoder (no released encoder emits this shape).
const LEGACY_1_0_SHAPE_B_FIXTURE: &[u8] =
    include_bytes!("fixtures/dialect-1_0-shape-b-exact-4096.ainf");

/// The F2 Shape B module: a depth-4096 chain ending in a `SecretRef` to a
/// literal-only `Interpolate` (SecretRef at depth 4095, Interpolate at
/// depth 4096, 4094 Unary nodes above the SecretRef). Same construction as
/// the fixture builder and the follow-up-3 module test.
fn shape_b_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let interp = module.push(Inode::Interpolate {
        parts: vec![InterpPart::Literal("hunter-2".to_string())],
    });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let mut cur = secret_ref;
    for _ in 0..4094 {
        cur = module.push(Inode::Unary {
            op: UnOp::Neg,
            expr: cur,
        });
    }
    module.set_root(Some(cur));
    module
}

#[test]
fn a_format_1_0_shape_b_image_at_exactly_4096_is_refused_with_depth() {
    // R2-INF-CANON-01 dialect-bump follow-up 4 F2 (MEDIUM): a
    // structurally valid 1.0 image at exactly content depth 4096 whose
    // deepest node is a SecretRef to a literal-only Interpolate. The
    // canonical proof's re-encode grows a promoted secret child, making
    // the encoded depth 4097 -- a ceiling, not a canonicality answer --
    // so the default modes must report `infinity/depth`, not
    // `infinity/not-canonical`. Before the fix they reported
    // not-canonical, and class 4 as worded ("depth is over 4096") did
    // not cover the image either.
    let header = Header::parse(LEGACY_1_0_SHAPE_B_FIXTURE).expect("the 1.0 header parses");
    assert_eq!(
        (header.major, header.minor),
        (1, 0),
        "the fixture is format 1.0"
    );
    assert_eq!(
        header.dialect_hash, DIALECT_HASH_GOLDEN_1_0,
        "the fixture carries the legacy 1.0 dialect"
    );
    assert_eq!(
        active_infinity::ir::hash_hex(
            &hash_image(LEGACY_1_0_SHAPE_B_FIXTURE).expect("hash the fixture")
        ),
        "093ef25341e4cf30767503b135c743ee1ac9f3901c976fbbd4e6049b7b733779",
        "the fixture bytes hash to the pinned content hash"
    );
    validate_with(LEGACY_1_0_SHAPE_B_FIXTURE, lenient())
        .expect("lenient validation must accept the structurally valid 1.0 image");
    let decoded = decode_with(LEGACY_1_0_SHAPE_B_FIXTURE, lenient())
        .expect("lenient decode must accept the structurally valid 1.0 image");
    assert_eq!(
        decoded.node_count(),
        4096,
        "the fixture holds the 4096-node Shape B module"
    );
    let error = validate(LEGACY_1_0_SHAPE_B_FIXTURE)
        .expect_err("plain validation must refuse the exactly-4096 1.0 image");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
    match &error {
        Error::Depth { limit } => {
            assert_eq!(*limit, 4096, "the refusal names the default depth ceiling")
        }
        other => panic!("expected Error::Depth, got {other:?}"),
    }
    let error = decode_with(LEGACY_1_0_SHAPE_B_FIXTURE, DecodeOpts::default())
        .expect_err("default decode must refuse the exactly-4096 1.0 image");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
    // And the current encoder refuses the same source, so no re-encode
    // migration exists: the source must be edited, not rebuilt.
    let error = encode(&shape_b_module())
        .expect_err("the current encoder must refuse the promoted 4097-deep source");
    assert_eq!(error.code(), "infinity/depth", "{error:?}");
}
