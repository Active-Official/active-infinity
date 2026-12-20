//! Optional proof-carrying sidecars.
//!
//! An image stays self-describing: its Blake3 content hash is over its canonical
//! bytes. A sidecar adds the properties a consumer usually wants to check
//! before decoding — size, node and edge counts, whether secrets are present,
//! the dialect, and an optional companion schema's hash — so a verifier can
//! confirm the claims without trusting the producer's word.
//!
//! The sidecar is not authority: it never grants anything, and a proof that
//! does not match its image is refused with `infinity/proof`.
//!
//! [`Proof::verify`] pays a full canonical validation (decode +
//! re-encode), so a service triaging attacker-supplied pairs should use
//! [`Proof::verify_header`] first: it parses the 224-byte header, checks
//! the claimed counts against the header fields, and verifies the Blake3
//! content hash by streaming the bytes -- no decode, no re-encode, no
//! materialisation. The header path checks integrity and claimed counts
//! only: it does not prove canonicality (only the header's canonical flag
//! is compared) and it cannot check a companion schema.
//!
//! A verification rejection carries one fixed message, `the proof does not
//! verify`, whatever check failed: the distinguishing messages the checks
//! produce internally are never forwarded, because they would be an oracle to
//! anyone verifying attacker-supplied sidecars. (Parse and issue rejections
//! still name their fault; they describe the sidecar or image itself, not a
//! verification comparison.) The JSON parser accepts only the fields this
//! version defines, so a future or smuggled key cannot ride along on a sidecar
//! that verifies.

use crate::hash_image;
use crate::layout::{Header, Meta, Section, FLAG_CANONICAL};
use crate::schema::Schema;
use crate::{content_hash, validate_canonical, Error, Limits, Result};

/// Format tag carried by the JSON sidecar.
pub const PROOF_FORMAT: &str = "active-infinity/proof/1";

/// Largest JSON sidecar accepted, in bytes.
///
/// A sidecar is a fixed set of scalar fields (a hash, six numbers, a boolean and
/// an optional hash), so a few hundred bytes is the real size. This ceiling
/// stops a hostile file from forcing an unbounded parse.
pub const MAX_SIDECAR_BYTES: usize = 16 << 10;

/// The complete field set of `active-infinity/proof/1`.
#[cfg(feature = "json")]
const PROOF_FIELDS: [&str; 11] = [
    "format",
    "content_hash",
    "size",
    "nodes",
    "edges",
    "secrets",
    "major",
    "minor",
    "dialect_hash",
    "canonical",
    "schema_hash",
];

/// A proof sidecar for one canonical image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// Blake3 content hash of the canonical image.
    pub content_hash: [u8; 32],
    /// Total image size, in bytes.
    pub size: u64,
    /// Node count.
    pub nodes: u32,
    /// Edge count.
    pub edges: u32,
    /// Secret-table entries (the redaction obligation: zero means none).
    pub secrets: u32,
    /// AINF major version.
    pub major: u16,
    /// AINF minor version.
    pub minor: u16,
    /// Dialect hash the image was encoded with.
    pub dialect_hash: u64,
    /// Whether the image re-encodes to the same bytes.
    pub canonical: bool,
    /// Content hash of the companion schema, when one was checked.
    pub schema_hash: Option<[u8; 32]>,
}

impl Proof {
    /// Issue a proof for a canonical image.
    pub fn issue(image: &[u8]) -> Result<Proof> {
        Proof::issue_with_schema(image, None)
    }

    /// Issue a proof and verify the image against a companion schema.
    ///
    /// The schema's own content hash is recorded so a verifier can require the
    /// exact schema that was used. The hash is over the schema's *canonical*
    /// bytes (INF-PROOF-03): `Schema::from_bytes` accepts a logically-valid
    /// schema whose canonical flag is cleared and canonicalizes it, so the
    /// identity of a schema is its canonical form, not the bytes the caller
    /// happened to hand over -- every byte form of one schema records one hash.
    pub fn issue_with_schema(image: &[u8], schema: Option<&[u8]>) -> Result<Proof> {
        let meta = validate_canonical(image, Limits::default())?;
        let schema_hash = match schema {
            Some(bytes) => {
                let schema = Schema::from_bytes(bytes)?;
                schema.validate_bytes(image)?;
                // Identity is over the canonical bytes, not the supplied
                // bytes: hashing `bytes` here would refuse a valid schema
                // whose canonical flag is cleared (`content_hash` proves
                // canonicality by default) and would give one schema two
                // identities. `from_bytes` already canonicalized the schema,
                // so `to_bytes` is its canonical form.
                Some(content_hash(&schema.to_bytes()?)?)
            }
            None => None,
        };
        Ok(Proof::from_meta(&meta, schema_hash))
    }

    /// Verify that this proof describes `image`.
    ///
    /// When the proof records a schema hash, the same schema must be
    /// supplied -- in any byte form, since the recorded hash is over its
    /// canonical bytes (INF-PROOF-03) -- and must still accept the image.
    ///
    /// This is the full-cost check: it runs a complete canonical validation
    /// (decode + re-encode). For a cheap pre-decode triage gate, use
    /// [`Proof::verify_header`].
    pub fn verify(&self, image: &[u8]) -> Result<()> {
        self.verify_with_schema(image, None)
    }

    /// Verify a proof that may carry a schema hash.
    ///
    /// Every image or schema fault is reported as the single generic
    /// `Error::Proof("the proof does not verify")` -- the sidecar's code,
    /// with one fixed message, so a verifier cannot learn which check
    /// failed; a resource ceiling is passed through.
    pub fn verify_with_schema(&self, image: &[u8], schema: Option<&[u8]>) -> Result<()> {
        self.check(image, schema).map_err(|error| match error {
            Error::Limit { .. } => error,
            _ => Error::Proof("the proof does not verify"),
        })
    }

    /// Verify this proof against `image` without decoding it.
    ///
    /// Parses the 224-byte header, checks the claimed `size`, `nodes`,
    /// `edges`, `secrets`, `major`, `minor` and `dialect_hash` against the
    /// header fields, and verifies the Blake3 content hash by streaming the
    /// bytes -- no decode, no re-encode, no materialisation. The claimed
    /// counts are also checked against the `Limits::default()` ceilings, so
    /// a header the full verifier would refuse on limits is refused here
    /// too, with `infinity/limit`.
    ///
    /// This is the cheap triage path the sidecar exists for: a service
    /// verifying attacker-supplied image+sidecar pairs can reject a
    /// mismatch here before paying for a decode. It costs one streaming
    /// hash and allocates nothing proportional to the image size.
    ///
    /// What it does *not* check: canonicality -- only the header's
    /// `FLAG_CANONICAL` bit is compared against the proof's `canonical`
    /// claim, and a non-canonical image can still carry the flag, so only
    /// [`Proof::verify`] proves canonicality. It also cannot check a
    /// companion schema: a proof that carries a `schema_hash` is refused
    /// here and must go through [`Proof::verify_with_schema`]. A header
    /// mismatch is reported as the single generic
    /// `Error::Proof("the proof does not verify")`, like the full check.
    pub fn verify_header(&self, image: &[u8]) -> Result<()> {
        self.verify_header_checked(image)
            .map_err(|error| match error {
                Error::Limit { .. } => error,
                _ => Error::Proof("the proof does not verify"),
            })
    }

    /// The header-only verifying body, split out so header faults pass
    /// through one mapping to the sidecar's code.
    fn verify_header_checked(&self, image: &[u8]) -> Result<()> {
        // A companion schema can only be checked by decoding the image, so
        // the header path cannot confirm a schema-carrying proof at all.
        if self.schema_hash.is_some() {
            return Err(Error::Proof(
                "the proof carries a schema hash; use verify_with_schema",
            ));
        }
        let header = Header::parse(image)?;
        // The triage gate refuses what the full verifier would refuse on
        // limits, using the same hardcoded default profile as `verify`.
        // Limits run before the size check so an over-ceiling claim is
        // refused even from a truncated buffer, without touching bytes
        // past the header.
        let limits = Limits::default();
        if header.total_size > limits.max_total_bytes {
            return Err(Error::Limit {
                kind: "total bytes",
                limit: limits.max_total_bytes,
            });
        }
        if header.span(Section::Nodes).count > limits.max_nodes {
            return Err(Error::Limit {
                kind: "nodes",
                limit: limits.max_nodes as u64,
            });
        }
        if header.span(Section::Edges).count > limits.max_edges {
            return Err(Error::Limit {
                kind: "edges",
                limit: limits.max_edges as u64,
            });
        }
        if header.span(Section::Secrets).count > limits.max_secrets {
            return Err(Error::Limit {
                kind: "secrets",
                limit: limits.max_secrets as u64,
            });
        }
        if image.len() as u64 != header.total_size || self.size != header.total_size {
            return Err(Error::Proof("size differs"));
        }
        // The stored hash must agree with the bytes (the image is
        // internally consistent) and with the proof (the proof describes
        // this image). `hash_image` streams the hash with the hash field
        // zeroed and allocates nothing proportional to the image size.
        let actual = hash_image(image)?;
        if actual != header.content_hash || actual != self.content_hash {
            return Err(Error::Proof("content hash differs"));
        }
        if header.span(Section::Nodes).count != self.nodes
            || header.span(Section::Edges).count != self.edges
            || header.span(Section::Secrets).count != self.secrets
            || header.major != self.major
            || header.minor != self.minor
            || header.dialect_hash != self.dialect_hash
        {
            return Err(Error::Proof("metadata differs"));
        }
        // `verify` refuses a sidecar that denies canonical form; the header
        // path mirrors that and additionally requires the image to carry the
        // canonical flag. The flag is a claim, not a proof: a non-canonical
        // image can still carry it, so only `verify` proves canonicality.
        if !self.canonical {
            return Err(Error::Proof(
                "the sidecar does not describe a canonical image",
            ));
        }
        if header.flags & FLAG_CANONICAL == 0 {
            return Err(Error::Proof("the image is not marked canonical"));
        }
        Ok(())
    }

    /// The verifying body, split out so image and schema faults pass through
    /// one mapping to the sidecar's code.
    fn check(&self, image: &[u8], schema: Option<&[u8]>) -> Result<()> {
        let meta = validate_canonical(image, Limits::default())?;
        let actual = Proof::from_meta(&meta, self.schema_hash);
        if actual.content_hash != self.content_hash {
            return Err(Error::Proof("content hash differs"));
        }
        if actual.size != self.size
            || actual.nodes != self.nodes
            || actual.edges != self.edges
            || actual.secrets != self.secrets
            || actual.major != self.major
            || actual.minor != self.minor
            || actual.dialect_hash != self.dialect_hash
        {
            return Err(Error::Proof("metadata differs"));
        }
        // `validate_canonical` only accepts an image that re-encodes to itself,
        // so a verified image is canonical by construction. A sidecar that
        // claims otherwise was edited (or describes a different image).
        if !self.canonical {
            return Err(Error::Proof(
                "the sidecar does not describe a canonical image",
            ));
        }
        match (self.schema_hash, schema) {
            (Some(expected), Some(bytes)) => {
                // The recorded hash is over the canonical schema bytes
                // (INF-PROOF-03), so the supplied form is canonicalized
                // before it is hashed: a proof issued with one byte form of
                // a schema must verify with every other byte form of it.
                // Parsing first also keeps a malformed schema a schema fault,
                // as before, and the caller maps every fault to the one
                // generic message.
                let schema = Schema::from_bytes(bytes)?;
                let actual = content_hash(&schema.to_bytes()?)?;
                if actual != expected {
                    return Err(Error::Proof("schema hash differs"));
                }
                schema.validate_bytes(image)?;
            }
            (Some(_), None) => {
                return Err(Error::Proof("the proof requires its companion schema"));
            }
            (None, Some(_)) => {
                return Err(Error::Proof("the proof carries no schema hash"));
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Whether the image carries secret values and therefore must be redacted
    /// on every projection.
    pub fn requires_redaction(&self) -> bool {
        self.secrets > 0
    }

    /// Render the sidecar as JSON.
    #[cfg(feature = "json")]
    pub fn to_json(&self) -> String {
        let mut map = serde_json::Map::new();
        map.insert("format".to_string(), PROOF_FORMAT.into());
        map.insert("content_hash".to_string(), hex(&self.content_hash).into());
        map.insert("size".to_string(), self.size.into());
        map.insert("nodes".to_string(), self.nodes.into());
        map.insert("edges".to_string(), self.edges.into());
        map.insert("secrets".to_string(), self.secrets.into());
        map.insert("major".to_string(), self.major.into());
        map.insert("minor".to_string(), self.minor.into());
        // R2-INF-PRF-01: the dialect hash is above 2^53, so a bare JSON number
        // is corrupted by any f64/JS consumer on `JSON.parse`. Emit the
        // canonical decimal string `from_json` already accepts; a bare number
        // stays accepted on parse for sidecars already issued.
        map.insert(
            "dialect_hash".to_string(),
            self.dialect_hash.to_string().into(),
        );
        map.insert("canonical".to_string(), self.canonical.into());
        map.insert(
            "schema_hash".to_string(),
            match self.schema_hash {
                Some(hash) => serde_json::Value::String(hex(&hash)),
                None => serde_json::Value::Null,
            },
        );
        serde_json::Value::Object(map).to_string()
    }

    /// Parse a JSON sidecar.
    ///
    /// The text is bounded before parsing: a sidecar is a fixed set of scalar
    /// fields, so anything beyond a few hundred bytes is hostile. serde_json's
    /// own recursion limit bounds nesting.
    #[cfg(feature = "json")]
    pub fn from_json(text: &str) -> Result<Proof> {
        if text.len() > MAX_SIDECAR_BYTES {
            return Err(Error::Proof("sidecar is larger than its ceiling"));
        }
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| Error::Proof("sidecar is not JSON"))?;
        let object = value
            .as_object()
            .ok_or(Error::Proof("sidecar is not a JSON object"))?;
        for field in object.keys() {
            if !PROOF_FIELDS.contains(&field.as_str()) {
                return Err(Error::Proof("sidecar carries an unknown field"));
            }
        }
        if value.get("format").and_then(|v| v.as_str()) != Some(PROOF_FORMAT) {
            return Err(Error::Proof("unknown sidecar format"));
        }
        let hash = value
            .get("content_hash")
            .and_then(|v| v.as_str())
            .ok_or(Error::Proof("missing content hash"))?;
        let content_hash = parse_hex32(hash)?;
        // A JSON number stays exact in serde_json's u64 path, but a verifier
        // written in a language whose numbers are f64 (JavaScript) loses
        // precision past 2^53. Accepting a decimal string as well lets such a
        // producer round-trip `dialect_hash` without a v2 format.
        let number = |key: &str| -> Result<u64> {
            match value.get(key) {
                Some(serde_json::Value::Number(number)) => number
                    .as_u64()
                    .ok_or(Error::Proof("numeric field is not an unsigned integer")),
                Some(serde_json::Value::String(text)) => {
                    // Canonical decimal only: no sign, no leading zeros. A
                    // stricter producer never emits them, and a cross-language
                    // verifier that parses with a different library would
                    // otherwise disagree about the same bytes.
                    if text.is_empty()
                        || !text.bytes().all(|byte| byte.is_ascii_digit())
                        || (text.len() > 1 && text.starts_with('0'))
                    {
                        return Err(Error::Proof(
                            "numeric string is not a canonical unsigned integer",
                        ));
                    }
                    text.parse()
                        .map_err(|_| Error::Proof("numeric string is out of range"))
                }
                _ => Err(Error::Proof("missing numeric field")),
            }
        };
        let u32_field = |key: &str| -> Result<u32> {
            u32::try_from(number(key)?).map_err(|_| Error::Proof("field out of range"))
        };
        let schema_hash = match value.get("schema_hash") {
            // The field is mandatory and `null` is the canonical spelling for
            // "no schema"; accepting a missing key would give one proof two
            // byte encodings.
            None => return Err(Error::Proof("the schema_hash field is required")),
            Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(text)) => Some(parse_hex32(text)?),
            Some(_) => return Err(Error::Proof("schema hash is not a string")),
        };
        Ok(Proof {
            content_hash,
            size: number("size")?,
            nodes: u32_field("nodes")?,
            edges: u32_field("edges")?,
            secrets: u32_field("secrets")?,
            major: u16::try_from(number("major")?)
                .map_err(|_| Error::Proof("major out of range"))?,
            minor: u16::try_from(number("minor")?)
                .map_err(|_| Error::Proof("minor out of range"))?,
            dialect_hash: number("dialect_hash")?,
            canonical: value
                .get("canonical")
                .and_then(|v| v.as_bool())
                .ok_or(Error::Proof("missing canonical flag"))?,
            schema_hash,
        })
    }

    fn from_meta(meta: &Meta, schema_hash: Option<[u8; 32]>) -> Proof {
        Proof {
            content_hash: meta.content_hash,
            size: meta.total_size,
            nodes: meta.nodes,
            edges: meta.edges,
            secrets: meta.secrets,
            major: meta.major,
            minor: meta.minor,
            dialect_hash: meta.dialect_hash,
            canonical: true,
            schema_hash,
        }
    }
}

#[cfg(feature = "json")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(feature = "json")]
fn parse_hex32(text: &str) -> Result<[u8; 32]> {
    // `text.len()` counts bytes. Slicing a `str` by byte index panics when the
    // index is not a char boundary, so a 64-byte non-ASCII string used to abort
    // the verifier. Parse bytes instead.
    if text.len() != 64 || !text.is_ascii() {
        return Err(Error::Proof("hash must be 64 ASCII hex characters"));
    }
    let bytes = text.as_bytes();
    let digit = |byte: u8| -> Result<u8> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(Error::Proof("hash is not hex")),
        }
    };
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = digit(bytes[index * 2])? * 16 + digit(bytes[index * 2 + 1])?;
    }
    Ok(out)
}
