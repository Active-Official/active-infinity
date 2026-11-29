//! Regression tests for R2-INF-ENC-03 (Medium, W13-R2-B12): with
//! `EncodeOpts { write_hash: false }` the encoder wrote a structurally
//! complete image whose `content_hash` header field was `[0u8; 32]` -- a
//! lie in the header -- and default `decode()` refused it with
//! `Error::HashMismatch` ("content hash mismatch"). There was no in-repo
//! consumer of `write_hash: false` and no API to fill the hash in later,
//! so the option's only observable effect was producing an undecodable
//! image.
//!
//! The fix removes `write_hash` from `EncodeOpts`: the hash is always
//! written (the content address; the format has no hashless mode), so
//! every `encode()` output passes default decode's hash check by
//! construction. `mark_canonical` is untouched (its `false` arm is
//! by-design two-tier validity, covered by
//! `the_store_refuses_a_non_canonical_image` in the marathon suite).
//!
//! Probe-first (measured on main 3318198f, before the fix -- the `PROBE`
//! lines of `scratch/enc03/f1-enc03-probe-pre-fix.log`): REPRODUCED --
//! encode with `write_hash: false` returned `Ok` (264 bytes) with the
//! stored hash field bytes[16..48] all zero; lenient
//! `validate_with(verify_hash: false, verify_canonical: false)` reported
//! `Meta.content_hash == [0; 32]`; default `validate()` and default
//! `decode()` both refused with `Error::HashMismatch`
//! ("content hash mismatch"). (Probe correction, measured live: default
//! `validate()` has `verify_hash: true`, so it refuses before returning
//! `Meta`; the zero hash is observed through the lenient path.)
//!
//! The old literal `EncodeOpts { write_hash: false, .. }` no longer
//! compiles; that is proven as a compile-level check in the checks log
//! (a test file containing that literal cannot be a runtime test).

use active_infinity::{
    decode, decode_with, encode, encode_with, encode_with_limits, hash_image, validate,
    validate_with, DecodeOpts, EncodeOpts, InfinityModule, Inode, Limits, ProvEntry, ProvValue,
    Provenance,
};

fn small_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    module
}

#[test]
fn r2_inf_enc03_default_encode_has_nonzero_hash_and_decodes() {
    // (a) Encode with default opts: validate() reports a NON-zero
    // content hash and default decode() succeeds. Pre-fix this shape
    // with `write_hash: false` carried a zero hash and default decode
    // refused with HashMismatch.
    let module = small_module();
    let bytes = encode(&module).expect("default encode must succeed");
    assert!(
        !bytes[16..48].iter().all(|b| *b == 0),
        "the stored hash field bytes[16..48] must not be all zero"
    );
    let meta = validate(&bytes).expect("default validate must accept the encoded image");
    assert_ne!(
        meta.content_hash, [0u8; 32],
        "Meta.content_hash must be non-zero after the fix"
    );
    let decoded = decode(&bytes).expect("default decode must accept the encoded image");
    assert_eq!(
        encode(&decoded).expect("re-encode of the decoded module"),
        bytes,
        "decode/encode must round-trip to identical bytes"
    );
}

#[test]
fn r2_inf_enc03_written_hash_is_correct_content_hash() {
    // (b) The written hash is the correct content hash: the stored hash
    // equals an independent recomputation over the image
    // (`hash_image` hashes image[..16] + 32 zero bytes + image[48..],
    // i.e. the hash field itself is excluded), and the public
    // `content_hash` accessor agrees with `validate()`'s Meta.
    let module = small_module();
    let bytes = encode(&module).expect("default encode must succeed");
    let meta = validate(&bytes).expect("default validate must accept the encoded image");
    let recomputed = hash_image(&bytes).expect("hash_image must succeed on the encoded image");
    assert_eq!(
        meta.content_hash, recomputed,
        "the stored hash must equal the recomputed content hash"
    );
    assert_eq!(
        active_infinity::content_hash(&bytes).expect("content_hash must succeed"),
        meta.content_hash,
        "content_hash() must agree with Meta.content_hash"
    );
    assert_ne!(recomputed, [0u8; 32], "the correct hash must be non-zero");
}

#[test]
fn r2_inf_enc03_reencode_is_deterministic() {
    // (b) Deterministic re-encode gives identical bytes: the hash is a
    // pure function of the image, so two encodes of one module are
    // byte-identical (including the hash field), and `encode_with` with
    // default opts agrees with `encode`.
    let module = small_module();
    let first = encode(&module).expect("first encode must succeed");
    let second = encode(&module).expect("second encode must succeed");
    assert_eq!(first, second, "two encodes of one module must be identical");
    let with_opts = encode_with(&module, EncodeOpts::default()).expect("encode_with default");
    assert_eq!(
        first, with_opts,
        "encode_with(default opts) must equal encode()"
    );
}

fn raised_prov_module() -> InfinityModule {
    // Same shape as the ENC-02 R1-F1 fixture (5,000 provenance entries
    // under a raised `max_prov_bytes` of 1 MiB): default `encode()`
    // refuses it (`"provenance"` 65,536); `encode_with_limits` admits it.
    let mut m = InfinityModule::new();
    let root = m.push(Inode::Null);
    m.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..5000)
        .map(|i| ProvEntry {
            key: format!("k{i:05}"),
            value: ProvValue::Text("v".to_string()),
        })
        .collect();
    m.set_provenance(Some(Provenance {
        producer: Some("probe".to_string()),
        timestamp_ms: 0,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    m
}

#[test]
fn r2_inf_enc03_raised_prov_limit_round_trips_with_canonical_proof() {
    // (c) Regression guard for the `src/validate.rs:183-191` literal
    // change (dropping `write_hash: true` from the canonical-proof
    // re-encode): an image admitted under raised ceilings must not be
    // refused by its own proof. The proof re-encodes under the caller's
    // limits and must now write the hash unconditionally, exactly as
    // the direct encode does.
    let limits = Limits {
        max_prov_bytes: 1 << 20,
        ..Limits::default()
    };
    let m = raised_prov_module();
    let bytes = encode_with_limits(&m, limits)
        .expect("ENC-03(c): 5,000 provenance entries fit a 1 MiB provenance ceiling");
    // Control: the lenient path never failed -- a refusal here would
    // live in the canonical proof, not in the decode.
    decode_with(
        &bytes,
        DecodeOpts {
            limits,
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("ENC-03(c): the raised-limit image must decode without the proof");
    let opts = DecodeOpts {
        limits,
        verify_canonical: true,
        ..DecodeOpts::default()
    };
    decode_with(&bytes, opts).expect(
        "ENC-03(c): the raised-limit image must decode with verify_canonical: true under the same limits",
    );
    validate_with(&bytes, opts).expect(
        "ENC-03(c): the raised-limit image must validate with verify_canonical: true under the same limits",
    );
    // The proof's re-encode writes the same hash the direct encode did.
    let meta = validate_with(&bytes, opts).expect("ENC-03(c): validate_with must succeed");
    assert_eq!(
        meta.content_hash,
        hash_image(&bytes).expect("ENC-03(c): hash_image must succeed"),
        "ENC-03(c): the stored hash must equal the recomputed content hash"
    );
}
