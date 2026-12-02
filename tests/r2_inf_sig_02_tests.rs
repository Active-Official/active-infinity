#![cfg(feature = "signatures")]

//! R2-INF-SIG-02: the signature path must honour a deployment's limits.
//!
//! Before the fix every signature entry point validated under
//! `Limits::default()` (1 GiB total, 64 MiB strings) and there was no way to
//! bound the trust-boundary entry point below the defaults. The new
//! `*_with_limits` entry points thread the caller's limits through
//! `verify_parts` and `envelope_limit`; the old methods stay as default
//! wrappers, so default behaviour is unchanged.
//!
//! The P7 audit probe (`probes/inf-signature/r2_sig_probe.rs`,
//! `p7_signature_path_ignores_stricter_limits`) is adapted here: a 2 MiB
//! string image is refused by `validate_canonical(strict)` yet was accepted
//! by `sign` + `from_bytes`. After the fix the `*_with_limits(strict)`
//! entry points must refuse it with `infinity/limit`.
//!
//! Run with the signatures feature: the module (and this suite) is
//! feature-gated, so a bare `cargo test --test r2_inf_sig_02_tests`
//! compiles to zero tests.
//!   cargo test --features signatures --test r2_inf_sig_02_tests -- --nocapture

use active_infinity::{
    content_hash, encode, validate_canonical, InfinityModule, Inode, Limits, SignedImage, Store,
};
use ed25519_dalek::SigningKey;

fn image(label: &str) -> Vec<u8> {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str(label.to_string()));
    module.set_root(Some(root));
    encode(&module).expect("encode")
}

fn image_with_string(bytes: usize) -> Vec<u8> {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Str("a".repeat(bytes)));
    module.set_root(Some(root));
    encode(&module).expect("encode")
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn temp_store_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("r2-sig02-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// P7, current behaviour, kept as the default-path pin: a 2 MiB string image
/// is refused by `validate_canonical(strict)` (string ceiling 1 MiB) but the
/// default signature path accepts it end to end. This test passes on the
/// UNFIXED tree (it is the live-defect proof) and must keep passing after
/// the fix (default behaviour unchanged).
#[test]
fn default_path_accepts_the_2mib_string_image() {
    let img = image_with_string(2 << 20);
    let strict_err = validate_canonical(&img, Limits::strict()).expect_err("strict refuses");
    assert_eq!(strict_err.code(), "infinity/limit", "{strict_err}");
    let signed = SignedImage::sign(img.clone(), &key()).expect("sign accepts under default");
    let parsed = SignedImage::from_bytes(&signed.to_bytes()).expect("from_bytes accepts");
    assert_eq!(parsed.image, signed.image);
    parsed.verify().expect("verify accepts under default");
    let hash = parsed
        .content_hash()
        .expect("content_hash accepts under default");
    assert_eq!(hash, content_hash(&img).expect("crate hash"));
    println!("default path accepts the 2 MiB-string image; strict validation refuses it");
}

/// P7, fixed behaviour: `sign_with_limits(strict)` refuses the image that
/// strict validation refuses.
#[test]
fn sign_with_limits_refuses_under_strict() {
    let img = image_with_string(2 << 20);
    let error = SignedImage::sign_with_limits(img, &key(), Limits::strict())
        .expect_err("sign_with_limits(strict) refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
}

/// P7, fixed behaviour: an envelope signed under the defaults is refused by
/// `from_bytes_with_limits(strict)`; the default parse still accepts it.
#[test]
fn from_bytes_with_limits_refuses_under_strict() {
    let img = image_with_string(2 << 20);
    let signed = SignedImage::sign(img, &key()).expect("sign under default");
    let bytes = signed.to_bytes();
    let error = SignedImage::from_bytes_with_limits(&bytes, Limits::strict())
        .expect_err("from_bytes_with_limits(strict) refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    let parsed = SignedImage::from_bytes(&bytes).expect("default from_bytes still accepts");
    assert_eq!(parsed.image, signed.image);
}

/// `verify_with_limits` and `content_hash_with_limits` refuse under strict
/// limits; the default methods still accept the same envelope.
#[test]
fn verify_and_content_hash_with_limits_refuse_under_strict() {
    let img = image_with_string(2 << 20);
    let signed = SignedImage::sign(img, &key()).expect("sign under default");
    let error = signed
        .verify_with_limits(Limits::strict())
        .expect_err("verify_with_limits(strict) refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    let error = signed
        .content_hash_with_limits(Limits::strict())
        .expect_err("content_hash_with_limits(strict) refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    signed.verify().expect("default verify still accepts");
    signed
        .content_hash()
        .expect("default content_hash still accepts");
}

/// A small image round-trips end to end under strict limits, including the
/// seed path, and the hash agrees with the crate hash and the direct hash.
#[test]
fn strict_round_trip() {
    let img = image("signed-image");
    let signed = SignedImage::sign_with_limits(img.clone(), &key(), Limits::strict())
        .expect("sign_with_limits(strict) on a small image");
    let parsed = SignedImage::from_bytes_with_limits(&signed.to_bytes(), Limits::strict())
        .expect("from_bytes_with_limits(strict)");
    assert_eq!(parsed.image, signed.image);
    parsed
        .verify_with_limits(Limits::strict())
        .expect("verify_with_limits(strict)");
    let hash = parsed
        .content_hash_with_limits(Limits::strict())
        .expect("content_hash_with_limits(strict)");
    assert_eq!(hash, content_hash(&img).expect("crate hash"));
    assert_eq!(hash, encode::hash_image(&img).expect("hash_image"));

    let seeded = SignedImage::sign_with_seed_with_limits(img.clone(), &[7u8; 32], Limits::strict())
        .expect("sign_with_seed_with_limits(strict)");
    assert_eq!(seeded.image, img);
    seeded
        .verify_with_limits(Limits::strict())
        .expect("seeded envelope verifies under strict");
}

/// The envelope ceiling is the parameter, not a constant: a ~9 MiB envelope
/// exceeds the strict ceiling (8 MiB + 4096) and is refused under strict
/// limits, while the default path still accepts it.
#[test]
fn envelope_ceiling_is_the_parameter() {
    let img = image_with_string(9 << 20);
    let signed = SignedImage::sign(img, &key()).expect("sign under default");
    let bytes = signed.to_bytes();
    assert!(
        bytes.len() as u64 > Limits::strict().max_total_bytes + 4096,
        "envelope ({} bytes) must exceed the strict envelope ceiling",
        bytes.len()
    );
    let error = SignedImage::from_bytes_with_limits(&bytes, Limits::strict())
        .expect_err("strict envelope ceiling refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    let error = SignedImage::sign_with_limits(image_with_string(9 << 20), &key(), Limits::strict())
        .expect_err("sign_with_limits(strict) refuses the 9 MiB image");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    SignedImage::from_bytes(&bytes).expect("default from_bytes still accepts the 9 MiB envelope");
}

/// A strict store refuses a 2 MiB-string envelope at `put_signed` and at
/// `get_signature` / `get_verified`; a default store stores and verifies the
/// same envelope. The store's handle limits are the policy, exactly as
/// `put` / `get` already enforce them.
#[test]
fn store_honours_its_handle_limits() {
    let img = image_with_string(2 << 20);
    let signed = SignedImage::sign(img.clone(), &key()).expect("sign under default");

    // Strict handle: put_signed refuses at the envelope verification.
    let dir = temp_store_dir("strict-put");
    let strict = Store::open_with_limits(&dir, Limits::strict()).expect("open strict store");
    let error = strict
        .put_signed(&signed)
        .expect_err("strict put_signed refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    let _ = std::fs::remove_dir_all(&dir);

    // Default store accepts and stores the same envelope.
    let dir = temp_store_dir("default-store");
    let store = Store::open(&dir).expect("open default store");
    let hash = store
        .put_signed(&signed)
        .expect("default put_signed accepts");
    assert_eq!(hash, content_hash(&img).expect("crate hash"));

    // The same directory under a strict handle refuses the envelope at read.
    let strict = Store::open_with_limits(&dir, Limits::strict()).expect("reopen strict");
    let error = strict
        .get_signature(&hash)
        .expect_err("strict get_signature refuses");
    assert_eq!(error.code(), "infinity/limit", "{error}");
    let error = strict
        .get_verified(&hash, None)
        .expect_err("strict get_verified refuses");
    println!("strict get_verified -> code={}", error.code());
    let _ = std::fs::remove_dir_all(&dir);

    // Default handle round-trips the stored envelope.
    let dir = temp_store_dir("default-roundtrip");
    let store = Store::open(&dir).expect("open default store");
    let hash = store
        .put_signed(&signed)
        .expect("default put_signed accepts");
    let got = store
        .get_signature(&hash)
        .expect("default get_signature")
        .expect("envelope present");
    assert_eq!(got.image, signed.image);
    assert_eq!(
        got.content_hash().expect("content_hash"),
        content_hash(&img).expect("crate hash")
    );
    let _ = std::fs::remove_dir_all(&dir);
}
