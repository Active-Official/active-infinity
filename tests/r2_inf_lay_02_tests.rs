//! R2-INF-LAY-02: bit 4 of the header flags word is reserved, not `streamed`.
//!
//! Bit 4 claimed "the module was reassembled from a stream", but
//! no verification path ever backed it: any writer could set it and the
//! canonical proof accepted it (it copied the claim into the re-encode),
//! the streamer never set it (`encode_stream` reproduces `encode(module)`
//! byte for byte), and `decode` stripped it. The flag is deleted: bit 4
//! left the known mask, so `Header::parse` refuses any image carrying it
//! with `UnknownFlags(0x10)`, and the stream decoder refuses a Begin frame
//! carrying it at the same check. `encode()` never emits bit 4, and genuine
//! stream reassembly still reproduces `encode(module)` byte for byte.

use active_infinity::layout::{Header, Limits};
use active_infinity::stream::{encode_stream, StreamDecoder};
use active_infinity::{
    decode, encode, hash_image, interop, validate_canonical, Error, InfinityModule, Inode,
};

/// Bit 4 of the image header flags word: the deleted `streamed` flag.
const BIT_4: u16 = 0x10;

fn tiny_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str("hello".to_string()));
    module.set_root(Some(root));
    module
}

/// A canonical image with bit 4 hand-set and the content hash recomputed,
/// i.e. a forgery claiming "reassembled from a stream".
fn flagged_image() -> Vec<u8> {
    let mut image = encode(&tiny_module()).expect("encode");
    assert_eq!(
        image[8] & BIT_4 as u8,
        0,
        "precondition: encode() must not set bit 4"
    );
    image[8] |= BIT_4 as u8;
    let hash = hash_image(&image).expect("hash");
    image[16..48].copy_from_slice(&hash);
    image
}

/// (a) A hand-set bit 4 is refused by the canonical proof with
/// `UnknownFlags(0x10)`: the tautological copy-from-input path is gone.
#[test]
fn hand_set_bit_4_is_refused_by_the_canonical_proof() {
    let forged = flagged_image();
    let err = validate_canonical(&forged, Limits::default())
        .expect_err("a bit-4 image must be refused by the canonical proof");
    assert!(
        matches!(err, Error::UnknownFlags(0x10)),
        "expected UnknownFlags(0x10), got {err:?}"
    );
    assert!(
        format!("{err}").contains("0x0010"),
        "bit 4 must be named in the error: {err}"
    );
}

/// (b) A hand-set bit 4 is refused by `Header::parse` with
/// `UnknownFlags(0x10)`: the flag is un-settable and un-accepted.
#[test]
fn hand_set_bit_4_is_refused_by_header_parse() {
    let forged = flagged_image();
    let err = Header::parse(&forged).expect_err("a bit-4 image must be refused at parse");
    assert!(
        matches!(err, Error::UnknownFlags(0x10)),
        "expected UnknownFlags(0x10), got {err:?}"
    );
}

/// (c) A decode→encode round-trip of a bit-4 image is REFUSED at parse, not
/// silently stripped: `decode` returns `Err`, and no re-encoded image
/// exists to compare.
#[test]
fn decode_of_a_bit_4_image_is_refused_not_stripped() {
    let forged = flagged_image();
    let err = decode(&forged).expect_err("decode must refuse a bit-4 image at parse");
    assert!(
        matches!(err, Error::UnknownFlags(0x10)),
        "expected UnknownFlags(0x10), got {err:?}"
    );
}

/// (d) Genuine stream reassembly produces flags WITHOUT bit 4 and an image
/// `== encode(module)`: the audit's (P3), now a permanent pin.
#[test]
fn genuine_stream_reassembly_has_no_bit_4_and_reproduces_encode() {
    let module = tiny_module();
    let frames = encode_stream(&module, 4096).expect("encode_stream");
    let mut decoder = StreamDecoder::new();
    for frame in &frames {
        decoder.push(frame).expect("push frame");
    }
    let reassembled = decoder.finish().expect("finish stream");
    let flags = u16::from_le_bytes([reassembled.image[8], reassembled.image[9]]);
    assert_eq!(flags & BIT_4, 0, "reassembly must not set bit 4");
    assert_eq!(
        reassembled.image,
        encode(&module).expect("encode"),
        "reassembly must reproduce encode(module) byte for byte"
    );
}

/// (e) `redact_image` on a bit-4 image returns `Err`: the header parse
/// inside the decode refuses it before any redaction runs.
#[test]
fn redact_image_refuses_a_bit_4_image() {
    let forged = flagged_image();
    let err = interop::redact_image(&forged).expect_err("redact_image must refuse a bit-4 image");
    assert!(
        matches!(err, Error::UnknownFlags(0x10)),
        "expected UnknownFlags(0x10), got {err:?}"
    );
}

/// (f) `encode()` never emits bit 4: a normal encode and a stream
/// reassembly both assert `flags & 0x10 == 0`, and `Header::parse`
/// accepts both.
#[test]
fn encode_never_emits_bit_4() {
    let module = tiny_module();
    let whole = encode(&module).expect("encode");
    let meta = Header::parse(&whole).expect("the plain header parses");
    assert_eq!(meta.flags & BIT_4, 0, "plain encode must not set bit 4");
    let frames = encode_stream(&module, 4096).expect("encode_stream");
    let mut decoder = StreamDecoder::new();
    for frame in &frames {
        decoder.push(frame).expect("push frame");
    }
    let reassembled = decoder.finish().expect("finish stream");
    let meta = Header::parse(&reassembled.image).expect("the reassembled header parses");
    assert_eq!(meta.flags & BIT_4, 0, "reassembly must not set bit 4");
}

/// (g) A Begin frame carrying bit 4 is refused by `StreamDecoder` with
/// `UnknownFlags(0x10)`: the Begin handler's known-mask check is the
/// enforcement for the stream path, with no production change to
/// `stream.rs`.
#[test]
fn a_begin_frame_carrying_bit_4_is_refused() {
    let frames = encode_stream(&tiny_module(), 4096).expect("encode_stream");
    let mut begin = frames[0].clone();
    assert_eq!(
        begin.payload.len(),
        24,
        "precondition: the Begin payload is 24 bytes"
    );
    begin.payload[4] |= BIT_4 as u8;
    let mut decoder = StreamDecoder::new();
    let err = decoder
        .push(&begin)
        .expect_err("a bit-4 Begin must be refused");
    assert!(
        matches!(err, Error::UnknownFlags(0x10)),
        "expected UnknownFlags(0x10), got {err:?}"
    );
}
