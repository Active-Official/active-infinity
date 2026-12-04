//! R2-INF-CANON-04 regression test: canonicality is byte-level, not
//! text-level -- NFC vs NFD spellings of the same text hash differently.
//!
//! The finding (AUDIT-REPORT-ROUND2.md §R2-INF-CANON-04, registry row 494):
//! canonicalisation compares and orders strings as raw UTF-8 bytes
//! (`strings.sort()` in `src/canonical.rs`, step 4 of the section-6
//! procedure in `docs/spec/layout.md`). Nothing anywhere in the pipeline
//! normalises text: no NFC/NFD handling in `normalize()`, the string heap,
//! or the interop boundary (`from_active_source`). Two modules whose only
//! difference is the Unicode normalisation form of a string -- NFC `é`
//! (U+00E9) vs NFD `e` + U+0301, canonically equivalent under Unicode --
//! therefore encode to different bytes and different content hashes.
//!
//! The fix is document-first (this is a Low): `docs/spec/layout.md` §6 now
//! states explicitly that canonicality is byte-level, not text-level, and
//! that no normalisation is performed. No unicode-normalisation dependency
//! is added and nothing is normalised in `normalize()` or
//! `from_active_source`; that would be a behaviour change, not this Low's
//! fix.
//!
//! This test pins the DOCUMENTED behaviour, so the difference is recorded
//! as by design, not a bug: the two forms encode differently (different
//! bytes and therefore different Blake3 content hashes) and each form
//! round-trips in its own form. Adapted from the audit's round-2 probe
//! (`p3_nfc_vs_nfd_hash_differently` in
//! `probes/inf-canonical/round2_inf_canonical.rs`), which was an
//! audit-time scratch file and does not exist in the repo.

use active_infinity::{content_hash_hex, decode, encode, InfinityModule, Inode};

/// Encode a module whose only node is the given string, as the root.
fn encode_str_root(text: &str) -> Vec<u8> {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str(text.to_string()));
    module.set_root(Some(root));
    encode(&module).expect("a single-Str module must encode")
}

/// The string bytes stored in the image, read back through `decode`.
/// The module holds exactly one node, so exactly one `Str` must survive.
fn decoded_str_bytes(image: &[u8]) -> Vec<u8> {
    let decoded = decode(image).expect("the encoded image must decode");
    let strings: Vec<&String> = decoded
        .nodes()
        .iter()
        .filter_map(|node| match node {
            Inode::Str(text) => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(
        strings.len(),
        1,
        "a single-Str module must decode to exactly one Str node, got {}",
        strings.len()
    );
    strings[0].as_bytes().to_vec()
}

/// R2-INF-CANON-04: NFC `é` (U+00E9) and NFD `e` + U+0301 are canonically
/// equivalent text under Unicode, but canonicality here is byte-level
/// (`docs/spec/layout.md` §6): the two spellings encode to different bytes
/// and different content hashes, and each round-trips in its own form.
#[test]
fn nfc_vs_nfd_encode_differently_and_each_round_trips_in_own_form() {
    // NFC: one code point U+00E9, UTF-8 [c3, a9].
    let nfc = "\u{e9}";
    // NFD: 'e' + combining acute U+0301, UTF-8 [65, cc, 81].
    let nfd = "e\u{301}";
    assert_eq!(nfc.as_bytes(), [0xc3, 0xa9], "NFC fixture must be U+00E9");
    assert_eq!(
        nfd.as_bytes(),
        [0x65, 0xcc, 0x81],
        "NFD fixture must be 'e' + U+0301"
    );
    assert_ne!(
        nfc.as_bytes(),
        nfd.as_bytes(),
        "the two fixtures must differ at the byte level"
    );

    let nfc_image = encode_str_root(nfc);
    let nfd_image = encode_str_root(nfd);
    println!("NFC image bytes: {}", nfc_image.len());
    println!("NFD image bytes: {}", nfd_image.len());

    // (a) Different bytes, and therefore different content hashes --
    // the finding's core. This is DOCUMENTED behaviour (layout.md §6:
    // canonicality is byte-level, not text-level), not a bug.
    assert_ne!(
        nfc_image, nfd_image,
        "R2-INF-CANON-04: NFC and NFD spellings of the same text must encode to different bytes"
    );
    let nfc_hash = content_hash_hex(&nfc_image).expect("hash the NFC image");
    let nfd_hash = content_hash_hex(&nfd_image).expect("hash the NFD image");
    println!("NFC content hash: {nfc_hash}");
    println!("NFD content hash: {nfd_hash}");
    assert_ne!(
        nfc_hash, nfd_hash,
        "R2-INF-CANON-04: NFC and NFD spellings of the same text must have different content hashes"
    );

    // (b) Each form round-trips in its own form: no normalisation
    // anywhere in the pipeline.
    assert_eq!(
        decoded_str_bytes(&nfc_image),
        vec![0xc3, 0xa9],
        "R2-INF-CANON-04: the NFC form must round-trip as U+00E9"
    );
    assert_eq!(
        decoded_str_bytes(&nfd_image),
        vec![0x65, 0xcc, 0x81],
        "R2-INF-CANON-04: the NFD form must round-trip as 'e' + U+0301"
    );
}
