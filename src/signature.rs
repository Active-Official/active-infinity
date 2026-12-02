//! Detached Ed25519 signature envelope for a canonical image.
//!
//! Signature is supply-chain evidence, not identity: the content hash remains
//! the Blake3 hash of the image. The envelope binds the image bytes and the
//! public key with a domain separator.
//!
//! Both [`SignedImage::sign`] and [`SignedImage::verify`] prove the canonical
//! form. A signature over a structurally valid image that does not re-encode to
//! itself would certify bytes no honest producer can reproduce and no store
//! accepts, so it is refused up front with `infinity/not-canonical`. Every
//! failure while parsing or verifying an envelope is reported as
//! `infinity/signature`: a caller that monitors that one code sees every
//! rejected envelope.
//!
//! Transient memory (INF-SIG-01): `sign` and `verify` each build the signed
//! message `DOMAIN || image` as one contiguous allocation -- a second full
//! copy of the image alongside it. The copy is inherent to the v1 envelope:
//! the signature covers the concatenated message and ed25519-dalek signs one
//! contiguous slice; the only streaming sign API is the `hazmat` feature's
//! `raw_sign_byupdate`, which is explicitly key-leak-unsafe and has no
//! verify counterpart, so it is deliberately not used. Eliminating the copy
//! needs an envelope v2 whose signed message is `DOMAIN || Blake3(image)` --
//! a format change requiring a version bump. `content_hash`, by contrast,
//! validates exactly once and hashes the validated bytes directly instead of
//! validating a second time.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::layout::Limits;
use crate::{validate_canonical, Error, Result};

const MAGIC: [u8; 4] = *b"AISG";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"active-infinity/signed-image/v1\0";
/// Magic, version, public key and signature ahead of the image.
const HEADER: usize = 4 + 1 + 32 + 64;

/// A detached signed image.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedImage {
    /// Canonical image bytes.
    pub image: Vec<u8>,
    /// Ed25519 public key.
    pub public_key: [u8; 32],
    /// Ed25519 signature over `DOMAIN || image`.
    pub signature: [u8; 64],
}

impl std::fmt::Debug for SignedImage {
    /// Prints the envelope's metadata, never the image.
    ///
    /// The image carries the secret heap, so the derived `Debug` would print it
    /// as a decimal byte list into any log or panic message.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SignedImage")
            .field("image_bytes", &self.image.len())
            .field("public_key", &hex(&self.public_key))
            .field("signature", &hex(&self.signature[..8]))
            .finish()
    }
}

impl SignedImage {
    /// Validate and sign an image.
    ///
    /// Transient memory: signing builds the signed message `DOMAIN || image`
    /// as a second full copy of the image; see the module docs (INF-SIG-01).
    pub fn sign(image: Vec<u8>, key: &SigningKey) -> Result<Self> {
        Self::sign_with_limits(image, key, Limits::default())
    }

    /// Validate and sign an image under the caller's limits.
    ///
    /// The limits bound the canonical validation, so a deployment that
    /// enforces `Limits::strict()` refuses here what the default path
    /// accepts instead of silently validating under the 1 GiB default.
    pub fn sign_with_limits(image: Vec<u8>, key: &SigningKey, limits: Limits) -> Result<Self> {
        validate_canonical(&image, limits)?;
        let mut message = Vec::with_capacity(DOMAIN.len() + image.len());
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(&image);
        let signature = key.sign(&message);
        Ok(Self {
            image,
            public_key: key.verifying_key().to_bytes(),
            signature: signature.to_bytes(),
        })
    }

    /// Sign an image from a raw 32-byte Ed25519 seed.
    ///
    /// A CLI or a deployment that keeps its key as bytes does not have to take
    /// a dependency on the signature crate to use the envelope.
    pub fn sign_with_seed(image: Vec<u8>, seed: &[u8; 32]) -> Result<Self> {
        Self::sign_with_seed_with_limits(image, seed, Limits::default())
    }

    /// Sign an image from a raw 32-byte Ed25519 seed, under the caller's limits.
    pub fn sign_with_seed_with_limits(
        image: Vec<u8>,
        seed: &[u8; 32],
        limits: Limits,
    ) -> Result<Self> {
        let key = SigningKey::from_bytes(seed);
        Self::sign_with_limits(image, &key, limits)
    }

    /// Verify the image, public key and signature. Fail closed on any mismatch.
    ///
    /// Transient memory: verification builds the signed message `DOMAIN || image`
    /// as a second full copy of the image; see the module docs (INF-SIG-01).
    ///
    /// The image must be canonical: a signature certifies bytes that re-encode
    /// to themselves. Any image fault is reported as `infinity/signature`, the
    /// envelope's code; a resource ceiling (`infinity/limit`) is passed through
    /// so a caller counting on that code still sees it.
    pub fn verify(&self) -> Result<()> {
        self.verify_with_limits(Limits::default())
    }

    /// Verify the image, public key and signature under the caller's limits.
    pub fn verify_with_limits(&self, limits: Limits) -> Result<()> {
        verify_parts(&self.image, &self.public_key, &self.signature, limits)
    }

    /// Content hash of the signed image.
    ///
    /// The image is validated exactly once: after `validate_canonical`
    /// proves it canonical, the hash is computed straight from the
    /// validated bytes instead of validating a second time. That is sound
    /// because validation refuses a stored hash that differs from the hash
    /// computed over the image, so a validated image's stored hash is the
    /// Blake3 hash of the image with the hash field zeroed (INF-SIG-01).
    ///
    /// A malformed image is an envelope fault (`infinity/signature`); a
    /// resource ceiling is passed through.
    pub fn content_hash(&self) -> Result<[u8; 32]> {
        self.content_hash_with_limits(Limits::default())
    }

    /// Content hash of the signed image, validated under the caller's limits.
    pub fn content_hash_with_limits(&self, limits: Limits) -> Result<[u8; 32]> {
        // Prove the image is canonical before hashing it. The envelope only
        // ever holds a canonical image, and a hash over any other bytes would
        // name content that re-encodes to something else.
        validate_canonical(&self.image, limits).map_err(envelope_fault)?;
        // Hash the already-validated bytes directly: `crate::content_hash`
        // would run the whole canonical validation a second time for the
        // same answer (INF-SIG-01).
        crate::encode::hash_image(&self.image).map_err(envelope_fault)
    }

    /// Serialize the detached envelope.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.image.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.image);
        out
    }

    /// Parse and verify a detached envelope.
    ///
    /// The input is bounded before the image is copied: an envelope is a
    /// canonical image plus a fixed header, so anything past the codec ceiling
    /// is refused with `infinity/limit`. Every other failure is
    /// `infinity/signature`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with_limits(bytes, Limits::default())
    }

    /// Parse and verify a detached envelope under the caller's limits.
    ///
    /// The input is bounded before the image is copied, under the caller's
    /// envelope ceiling: anything past it is refused with `infinity/limit`.
    pub fn from_bytes_with_limits(bytes: &[u8], limits: Limits) -> Result<Self> {
        let limit = envelope_limit(limits);
        if bytes.len() as u64 > limit {
            return Err(Error::Limit {
                kind: "signature envelope bytes",
                limit,
            });
        }
        if bytes.len() < HEADER || bytes[..4] != MAGIC {
            return Err(Error::Signature("bad envelope magic or length"));
        }
        if bytes[4] != VERSION {
            return Err(Error::Signature("unsupported envelope version"));
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&bytes[5..37]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[37..101]);
        // Verify the borrowed image first: copying a gigabyte-scale envelope
        // before the canonical proof would double the transient memory for an
        // input that is about to be refused.
        let image = &bytes[HEADER..];
        verify_parts(image, &public_key, &signature, limits)?;
        Ok(Self {
            image: image.to_vec(),
            public_key,
            signature,
        })
    }
}

/// Verify an image, key and signature without owning the image.
///
/// Split out so [`SignedImage::from_bytes`] can prove a borrowed slice before
/// copying it. Every image fault is `infinity/signature` except a resource
/// ceiling, which keeps `infinity/limit`.
fn verify_parts(
    image: &[u8],
    public_key: &[u8; 32],
    signature: &[u8; 64],
    limits: Limits,
) -> Result<()> {
    validate_canonical(image, limits).map_err(envelope_fault)?;
    let key =
        VerifyingKey::from_bytes(public_key).map_err(|_| Error::Signature("invalid public key"))?;
    // A small-order (weak) key makes verification independent of the message:
    // with R = identity and S = 0 the equation holds for any image, so an
    // envelope under such a key is a forgery that never needed a private
    // scalar. Refuse the key instead of reporting a verified envelope.
    if key.is_weak() {
        return Err(Error::Signature("the public key is weak"));
    }
    let signature = Signature::from_bytes(signature);
    let mut message = Vec::with_capacity(DOMAIN.len() + image.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(image);
    key.verify(&message, &signature)
        .map_err(|_| Error::Signature("signature does not verify"))?;
    Ok(())
}

/// Map a validation fault to the envelope's code, keeping a resource ceiling.
fn envelope_fault(error: Error) -> Error {
    match error {
        Error::Limit { .. } => error,
        _ => Error::Signature("the envelope's image does not validate"),
    }
}

/// Largest envelope accepted under the caller's limits: the image ceiling
/// plus the fixed header and room for a future extension.
fn envelope_limit(limits: Limits) -> u64 {
    limits.max_total_bytes.saturating_add(4096)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode, InfinityModule, Inode};

    fn image() -> Vec<u8> {
        let mut module = InfinityModule::new();
        let root = module.push(Inode::Str("signed-image".into()));
        module.set_root(Some(root));
        encode(&module).expect("encode")
    }

    #[test]
    fn signature_round_trips_and_rejects_tampering() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signed = SignedImage::sign(image(), &key).expect("sign");
        let bytes = signed.to_bytes();
        let parsed = SignedImage::from_bytes(&bytes).expect("verify envelope");
        assert_eq!(parsed.image, signed.image);
        assert_eq!(
            parsed.content_hash().unwrap(),
            signed.content_hash().unwrap()
        );

        let mut tampered = bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(SignedImage::from_bytes(&tampered).is_err());
    }

    /// A resource ceiling is a caller-facing contract, not an envelope fault.
    /// The verifier keeps `infinity/limit` so a caller that budgets on that code
    /// still sees it; every other image fault collapses to `infinity/signature`.
    #[test]
    fn a_ceiling_fault_keeps_the_limit_code() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut doctored = image();
        // The node count is the second word of the first section descriptor,
        // right after the 64-byte fixed prefix. Declaring u32::MAX nodes trips
        // `validate_counts` before the content hash is recomputed.
        doctored[68..72].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut message = DOMAIN.to_vec();
        message.extend_from_slice(&doctored);
        let signature = key.sign(&message);
        let mut bytes = MAGIC.to_vec();
        bytes.push(VERSION);
        bytes.extend_from_slice(&key.verifying_key().to_bytes());
        bytes.extend_from_slice(&signature.to_bytes());
        bytes.extend_from_slice(&doctored);
        let error = SignedImage::from_bytes(&bytes).expect_err("the image is refused");
        assert_eq!(error.code(), "infinity/limit", "{error}");
    }

    #[test]
    fn a_weak_key_envelope_is_refused() {
        // The identity point is a valid compressed Edwards point of small
        // order; with R = identity and S = 0 the verification equation holds
        // for every message.
        let image = image();
        let mut public_key = [0u8; 32];
        public_key[0] = 1;
        let mut signature = [0u8; 64];
        signature[0] = 1;
        let mut bytes = MAGIC.to_vec();
        bytes.push(VERSION);
        bytes.extend_from_slice(&public_key);
        bytes.extend_from_slice(&signature);
        bytes.extend_from_slice(&image);
        let error = SignedImage::from_bytes(&bytes).expect_err("the envelope is refused");
        assert_eq!(error.code(), "infinity/signature", "{error}");
    }

    #[test]
    fn content_hash_refuses_a_non_canonical_image() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut doctored = image();
        // Clear the canonical flag and rewrite the header hash so integrity
        // alone passes; a hash over these bytes would name content that
        // re-encodes to different bytes.
        doctored[8] &= !1;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&doctored[..16]);
        hasher.update(&[0u8; 32]);
        hasher.update(&doctored[48..]);
        let hash = *hasher.finalize().as_bytes();
        doctored[16..48].copy_from_slice(&hash);
        let signed = SignedImage {
            image: doctored,
            public_key: key.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        let error = signed.content_hash().expect_err("refused");
        assert_eq!(error.code(), "infinity/signature", "{error}");
    }

    /// `content_hash` reports envelope faults under the envelope's code, so a
    /// caller that matches on `infinity/signature` does not miss a malformed
    /// image behind a different error.
    #[test]
    fn content_hash_reports_the_envelope_code_for_a_corrupt_image() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signed = SignedImage {
            image: b"not an image".to_vec(),
            public_key: key.verifying_key().to_bytes(),
            signature: [0u8; 64],
        };
        let error = signed.content_hash().expect_err("the image is refused");
        assert_eq!(error.code(), "infinity/signature", "{error}");
    }

    /// `content_hash` hashes the already-validated image instead of
    /// validating a second time (INF-SIG-01): it must agree with the
    /// validating `crate::content_hash` and with `hash_image` on the same
    /// bytes. If the direct hash ever diverged from the validated one,
    /// this test fails at the equality assertion.
    #[test]
    fn content_hash_matches_crate_hash() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signed = SignedImage::sign(image(), &key).expect("sign");
        let hash = signed.content_hash().expect("content_hash");
        assert_eq!(
            hash,
            crate::content_hash(&signed.image).expect("crate hash")
        );
        assert_eq!(
            hash,
            crate::encode::hash_image(&signed.image).expect("hash_image")
        );
    }

    /// The hash value is stable across an envelope round trip: parsing the
    /// serialised envelope and hashing again must give the same hash
    /// (INF-SIG-01 -- the direct hash is the image's content hash, not a
    /// per-call artefact).
    #[test]
    fn content_hash_is_stable_across_envelope_round_trip() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signed = SignedImage::sign(image(), &key).expect("sign");
        let parsed = SignedImage::from_bytes(&signed.to_bytes()).expect("parse");
        assert_eq!(
            signed.content_hash().expect("hash"),
            parsed.content_hash().expect("hash")
        );
    }
}
