//! Proof-carrying sidecars: an issued proof verifies its image, and a
//! tampered image, proof or schema is refused.

use active_infinity::{
    content_hash, encode, hash_image, validate, Error, InfinityModule, Inode, Proof, Schema,
    TypeSpec,
};

fn vector(name: &str) -> Vec<u8> {
    std::fs::read(format!("tests/vectors/valid/{name}")).expect("vector")
}

fn instance(port: i64) -> Vec<u8> {
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Int(port));
    let root = module.push(Inode::Table {
        fields: vec![("port".to_string(), value)],
    });
    module.set_root(Some(root));
    encode(&module).expect("encode")
}

#[test]
fn a_proof_describes_its_image_and_verifies() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");
    let meta = validate(&image).expect("validate");
    assert_eq!(proof.content_hash, content_hash(&image).expect("hash"));
    assert_eq!(proof.size, meta.total_size);
    assert_eq!(proof.nodes, meta.nodes);
    assert_eq!(proof.secrets, meta.secrets);
    assert_eq!(proof.major, meta.major);
    assert_eq!(proof.minor, meta.minor);
    assert!(proof.canonical);
    assert!(proof.schema_hash.is_none());
    proof.verify(&image).expect("verify");
}

#[test]
fn a_tampered_image_is_refused() {
    let mut image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");
    let index = image.len() / 2;
    image[index] ^= 0x01;
    // The image either fails validation (structure or hash) or fails the proof
    // comparison; either way it must be refused, never accepted.
    let error = proof.verify(&image).expect_err("tampered image");
    assert!(
        error.code() == "infinity/proof" || error.code().starts_with("infinity/"),
        "{error:?}"
    );

    let truncated = &vector("full.ainf")[..100];
    assert!(proof.verify(truncated).is_err());
}

#[test]
fn a_tampered_sidecar_is_refused() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");

    let mut wrong_hash = proof.clone();
    wrong_hash.content_hash[0] ^= 0x01;
    assert_eq!(
        wrong_hash.verify(&image).expect_err("hash").code(),
        "infinity/proof"
    );

    let mut wrong_size = proof.clone();
    wrong_size.size += 1;
    assert_eq!(
        wrong_size.verify(&image).expect_err("size").code(),
        "infinity/proof"
    );

    let mut wrong_secrets = proof.clone();
    wrong_secrets.secrets += 1;
    assert_eq!(
        wrong_secrets.verify(&image).expect_err("secrets").code(),
        "infinity/proof"
    );
}

#[test]
fn a_non_canonical_image_is_refused_at_issue() {
    // A valid image with a non-zero content hash field would fail canonical
    // validation; the shipped non-canonical fixtures exercise that path.
    let path = std::path::Path::new("tests/vectors/valid/non_canonical.ainf");
    if let Ok(bytes) = std::fs::read(path) {
        let error = Proof::issue(&bytes).expect_err("non-canonical");
        assert_eq!(error.code(), "infinity/not-canonical");
    }
}

#[test]
fn a_companion_schema_is_recorded_and_required() {
    let image = instance(8080);
    let schema = Schema::from_fields(&[("port", TypeSpec::Int)], false)
        .expect("schema")
        .to_bytes()
        .expect("schema bytes");
    let proof = Proof::issue_with_schema(&image, Some(&schema)).expect("issue");
    assert_eq!(
        proof.schema_hash,
        Some(content_hash(&schema).expect("schema hash"))
    );
    proof
        .verify_with_schema(&image, Some(&schema))
        .expect("verified");
    // Verifying without the schema cannot confirm the shape.
    let error = proof.verify(&image).expect_err("schema required");
    assert_eq!(error.code(), "infinity/proof");
    // Supplying the schema to a proof that carries none is refused too.
    let plain = Proof::issue(&image).expect("plain");
    let error = plain
        .verify_with_schema(&image, Some(&schema))
        .expect_err("unexpected schema");
    assert_eq!(error.code(), "infinity/proof");
}

#[test]
fn a_schema_that_rejects_the_instance_fails_at_issue() {
    let image = instance(8080);
    let wrong = Schema::from_fields(&[("port", TypeSpec::String)], false)
        .expect("schema")
        .to_bytes()
        .expect("bytes");
    let error = Proof::issue_with_schema(&image, Some(&wrong)).expect_err("wrong type");
    assert_eq!(error.code(), "infinity/schema");
}

/// A logically-identical schema image whose canonical flag is cleared and
/// whose stored hash is recomputed over the unflagged bytes, so the image
/// is self-consistent (stored hash verifies) but not canonical.
fn unflagged_schema_bytes(canonical: &[u8]) -> Vec<u8> {
    let mut bytes = canonical.to_vec();
    // Header flags: u16 LE at bytes 8..10; FLAG_CANONICAL is bit 0.
    assert_ne!(bytes[8] & 0x01, 0, "canonical fixture must carry the flag");
    bytes[8] &= !0x01;
    let hash = hash_image(&bytes).expect("re-hash unflagged schema");
    bytes[16..48].copy_from_slice(&hash);
    bytes
}

/// INF-PROOF-03: schema identity is over the canonical bytes, not the bytes
/// the caller happened to hand over. `Schema::from_bytes` accepts a
/// logically-valid schema whose canonical flag is cleared (INF-SCHEMA-05)
/// and canonicalizes it, so both byte forms are one schema: they must record
/// one hash, and a proof issued with either form must verify with the other.
/// Before the fix, `issue_with_schema` hashed the supplied bytes, so the
/// unflagged form was refused outright (`infinity/not-canonical`, because
/// `content_hash` proves canonicality by default) and a proof issued with
/// the canonical form did not verify with the unflagged form.
#[test]
fn a_non_canonical_schema_form_records_the_canonical_hash() {
    let image = instance(8080);
    let canonical = Schema::from_fields(&[("port", TypeSpec::Int)], false)
        .expect("schema")
        .to_bytes()
        .expect("schema bytes");
    let unflagged = unflagged_schema_bytes(&canonical);
    assert_ne!(canonical, unflagged, "variant must differ in bytes");
    // The two byte strings are one schema: the loader accepts the unflagged
    // form and canonicalizes it back to exactly the canonical bytes.
    assert_eq!(
        Schema::from_bytes(&unflagged)
            .expect("unflagged schema loads")
            .to_bytes()
            .expect("schema bytes"),
        canonical
    );
    // Both forms record the same hash: the canonical hash.
    let proof_canonical =
        Proof::issue_with_schema(&image, Some(&canonical)).expect("issue canonical");
    let proof_unflagged =
        Proof::issue_with_schema(&image, Some(&unflagged)).expect("issue unflagged");
    assert_eq!(proof_canonical.schema_hash, proof_unflagged.schema_hash);
    assert_eq!(
        proof_canonical.schema_hash,
        Some(content_hash(&canonical).expect("schema hash"))
    );
    // And each form verifies a proof issued with the other.
    proof_canonical
        .verify_with_schema(&image, Some(&unflagged))
        .expect("canonical proof verifies with unflagged schema");
    proof_unflagged
        .verify_with_schema(&image, Some(&canonical))
        .expect("unflagged proof verifies with canonical schema");
}

#[cfg(feature = "json")]
#[test]
fn the_sidecar_round_trips_through_json() {
    let image = vector("simple.ainf");
    let schema = Schema::from_fields(&[("name", TypeSpec::String)], false).expect("schema");
    let _ = schema;
    let proof = Proof::issue(&image).expect("issue");
    let json = proof.to_json();
    assert!(json.contains("active-infinity/proof/1"), "{json}");
    let parsed = Proof::from_json(&json).expect("parse");
    assert_eq!(parsed, proof);
    parsed.verify(&image).expect("verify parsed");

    let mut tampered: serde_json::Value = serde_json::from_str(&json).expect("json");
    tampered["content_hash"] = serde_json::Value::String("00".repeat(32));
    let error = Proof::from_json(&tampered.to_string())
        .expect("parse")
        .verify(&image)
        .expect_err("tampered json");
    assert_eq!(error.code(), "infinity/proof");
}

/// R2-INF-PRF-01: `Proof::to_json` emitted `dialect_hash` as a bare JSON
/// number, but the shipped dialect hash is above 2^53, so any f64/JS
/// consumer corrupts every sidecar on `JSON.parse` (and serde_json re-emits
/// the rounded f64 in scientific notation, which `from_json` then refuses).
/// The emitter writes the canonical decimal string `from_json` already
/// accepts; a bare number stays accepted for sidecars already issued.
#[cfg(feature = "json")]
#[test]
fn to_json_emits_dialect_hash_as_a_decimal_string() {
    use active_infinity::layout::DIALECT_HASH_GOLDEN;

    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");
    assert_eq!(proof.dialect_hash, DIALECT_HASH_GOLDEN);
    assert!(
        proof.dialect_hash > (1u64 << 53),
        "the shipped hash is past 2^53: {}",
        proof.dialect_hash
    );
    let json = proof.to_json();
    // The string form, exactly the canonical decimal `from_json` accepts.
    assert!(
        json.contains(&format!("\"dialect_hash\":\"{}\"", DIALECT_HASH_GOLDEN)),
        "{json}"
    );
    // And no bare-number spelling of the same value anywhere in the sidecar.
    assert!(
        !json.contains(&format!("\"dialect_hash\":{}", DIALECT_HASH_GOLDEN)),
        "{json}"
    );
    // The other numeric fields stay bare numbers: only `dialect_hash` moves.
    assert!(json.contains(&format!("\"size\":{}", proof.size)), "{json}");
    assert!(
        json.contains(&format!("\"nodes\":{}", proof.nodes)),
        "{json}"
    );
    assert!(
        json.contains(&format!("\"edges\":{}", proof.edges)),
        "{json}"
    );
    assert!(
        json.contains(&format!("\"secrets\":{}", proof.secrets)),
        "{json}"
    );
    // The emitted sidecar still parses and verifies.
    let parsed = Proof::from_json(&json).expect("parse");
    assert_eq!(parsed, proof);
    parsed.verify(&image).expect("verify parsed");
}

/// R2-INF-PRF-01: sidecars already issued carry `dialect_hash` as a bare
/// number; the parser keeps accepting that form.
#[cfg(feature = "json")]
#[test]
fn from_json_still_accepts_a_bare_dialect_hash_number() {
    use active_infinity::layout::DIALECT_HASH_GOLDEN;

    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");
    let json = proof.to_json();
    let bare = json.replace(
        &format!("\"dialect_hash\":\"{}\"", DIALECT_HASH_GOLDEN),
        &format!("\"dialect_hash\":{}", DIALECT_HASH_GOLDEN),
    );
    assert_ne!(bare, json, "the probe must change the sidecar");
    let parsed = Proof::from_json(&bare).expect("a bare number still parses");
    assert_eq!(parsed, proof);
    parsed.verify(&image).expect("verify parsed");
}

/// R2-INF-PRF-01: the string form survives an f64 round-trip exactly, while
/// the bare number does not -- that loss is why the emitter writes a string.
/// (A JS verifier does `JSON.parse`, reads the string, and never touches
/// f64.)
#[cfg(feature = "json")]
#[test]
fn a_decimal_string_dialect_hash_survives_an_f64_round_trip() {
    use active_infinity::layout::DIALECT_HASH_GOLDEN;

    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");
    let json = proof.to_json();
    // The emitted string, parsed back through JSON and re-emitted, is intact.
    let value: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(
        value["dialect_hash"].as_str(),
        Some(DIALECT_HASH_GOLDEN.to_string().as_str()),
        "{json}"
    );
    let parsed = Proof::from_json(&value.to_string()).expect("re-emitted string parses");
    assert_eq!(parsed, proof);
    // Control for the claim: the same value as a bare f64 number does NOT
    // survive -- f64 rounds it down by 152.
    let as_f64 = DIALECT_HASH_GOLDEN as f64;
    assert_ne!(
        as_f64 as u64, DIALECT_HASH_GOLDEN,
        "f64 must lose this value"
    );
    assert_eq!(as_f64 as u64, 7_497_060_239_411_695_616);
}

#[cfg(feature = "json")]
#[test]
fn an_unknown_sidecar_format_is_refused() {
    let image = vector("simple.ainf");
    let proof = Proof::issue(&image).expect("issue");
    let json = proof
        .to_json()
        .replace("active-infinity/proof/1", "other/format");
    let error = Proof::from_json(&json).expect_err("format");
    assert_eq!(error.code(), "infinity/proof");
}

#[test]
fn redaction_is_reported_from_the_secret_table() {
    let with_secrets = vector("full.ainf");
    let meta = validate(&with_secrets).expect("validate");
    let proof = Proof::issue(&with_secrets).expect("issue");
    assert_eq!(proof.requires_redaction(), meta.secrets > 0);

    let empty = vector("empty.ainf");
    let proof = Proof::issue(&empty).expect("issue");
    let meta = validate(&empty).expect("validate");
    assert_eq!(proof.requires_redaction(), meta.secrets > 0);
}

#[test]
fn a_proof_for_one_image_does_not_verify_another() {
    let first = Proof::issue(&vector("full.ainf")).expect("issue");
    let error = first
        .verify(&vector("simple.ainf"))
        .expect_err("different image");
    assert!(matches!(error, Error::Proof(_)), "{error:?}");
}

/// `validate_canonical` only accepts an image that re-encodes to itself, so a
/// verified image is canonical. A sidecar that claims otherwise was edited; it
/// must not verify just because its hash still matches.
#[cfg(feature = "json")]
#[test]
fn a_sidecar_that_denies_canonical_form_is_refused() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");
    let json = proof.to_json();
    assert!(json.contains("\"canonical\":true"), "{json}");
    let edited = json.replace("\"canonical\":true", "\"canonical\":false");
    let parsed = Proof::from_json(&edited).expect("parse");
    assert!(!parsed.canonical);
    let error = parsed
        .verify(&image)
        .expect_err("a false canonical flag must not verify");
    assert_eq!(error.code(), "infinity/proof");
    // INF-PROOF-02: the fault no longer names itself -- every verification
    // failure carries the one generic message.
    assert_eq!(
        error.to_string(),
        "proof sidecar rejected: the proof does not verify",
        "{error}"
    );
}

/// A sidecar is a fixed set of scalar fields; a megabyte of JSON is hostile and
/// is refused before it is parsed.
#[cfg(feature = "json")]
#[test]
fn an_oversized_sidecar_is_refused_before_parsing() {
    let mut text = String::from("{\"format\":\"active-infinity/proof/1\"}");
    text.push_str(&" ".repeat(active_infinity::proof::MAX_SIDECAR_BYTES));
    let error = Proof::from_json(&text).expect_err("an oversized sidecar must be refused");
    assert_eq!(error.code(), "infinity/proof");
    assert!(error.to_string().contains("ceiling"), "{error}");
}

/// INF-PROOF-01: the header path verifies an issued proof without decoding,
/// and agrees with the full check on every valid vector.
#[test]
fn the_header_path_verifies_an_issued_proof() {
    for name in ["full.ainf", "simple.ainf", "empty.ainf"] {
        let image = vector(name);
        let proof = Proof::issue(&image).expect("issue");
        proof.verify_header(&image).expect("header verify");
        proof.verify(&image).expect("full verify");
    }
    // A proof for one image does not pass header triage for another.
    let first = Proof::issue(&vector("full.ainf")).expect("issue");
    let error = first
        .verify_header(&vector("simple.ainf"))
        .expect_err("different image");
    assert_eq!(error.code(), "infinity/proof");
}

/// INF-PROOF-01: every header field the proof claims is compared, and a
/// tampered image fails the hash before any decode is attempted.
#[test]
fn the_header_path_refuses_a_tampered_image_and_a_wrong_sidecar() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");

    let mut tampered = image.clone();
    tampered[image.len() / 2] ^= 0x01;
    let error = proof.verify_header(&tampered).expect_err("tampered image");
    assert_eq!(error.code(), "infinity/proof");
    // INF-PROOF-02: the fault no longer names itself -- every verification
    // failure carries the one generic message.
    assert_eq!(
        error.to_string(),
        "proof sidecar rejected: the proof does not verify",
        "{error}"
    );

    let truncated = &image[..100];
    assert!(proof.verify_header(truncated).is_err());

    // Non-capturing closures coerce to `fn` pointers, so the eight
    // one-field mutations share one type and fit in one array.
    let mutations: [fn(&mut Proof); 8] = [
        |p| p.content_hash[0] ^= 0x01,
        |p| p.size += 1,
        |p| p.nodes += 1,
        |p| p.edges += 1,
        |p| p.secrets += 1,
        |p| p.major += 1,
        |p| p.minor += 1,
        |p| p.dialect_hash = p.dialect_hash.wrapping_add(1),
    ];
    for mutate in mutations {
        let mut wrong = proof.clone();
        mutate(&mut wrong);
        let error = wrong.verify_header(&image).expect_err("wrong sidecar");
        assert_eq!(error.code(), "infinity/proof", "{error:?}");
    }
}

/// INF-PROOF-01: claimed counts over the default ceilings are refused with
/// `infinity/limit` before the size check or the hash, even from a buffer
/// whose only intact part is the header. Section counts live at
/// 64 + 8 * index + 4: nodes (index 0), edges (index 4), secrets (index 14).
#[test]
fn the_header_path_refuses_claims_over_the_default_limits() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");

    let mut huge = image.clone();
    huge[56..64].copy_from_slice(&((1 << 30) + 8u64).to_le_bytes());
    assert_eq!(
        proof
            .verify_header(&huge)
            .expect_err("oversize total")
            .code(),
        "infinity/limit"
    );

    for (offset, over) in [
        (68usize, (1u32 << 22) + 1),
        (100usize, (1u32 << 24) + 1),
        (180usize, (1u32 << 20) + 1),
    ] {
        let mut many = image.clone();
        many[offset..offset + 4].copy_from_slice(&over.to_le_bytes());
        assert_eq!(
            proof
                .verify_header(&many)
                .expect_err("over-ceiling count")
                .code(),
            "infinity/limit"
        );
    }
}

/// INF-PROOF-01: a proof that carries a schema hash cannot be confirmed by
/// the header path at all -- checking the schema needs a decode -- so it is
/// refused here and must go through `verify_with_schema`.
#[test]
fn the_header_path_refuses_a_schema_carrying_proof() {
    let image = instance(8080);
    let schema = Schema::from_fields(&[("port", TypeSpec::Int)], false)
        .expect("schema")
        .to_bytes()
        .expect("schema bytes");
    let proof = Proof::issue_with_schema(&image, Some(&schema)).expect("issue");
    assert!(proof.schema_hash.is_some());
    let error = proof
        .verify_header(&image)
        .expect_err("schema-carrying proof");
    assert_eq!(error.code(), "infinity/proof");
    // INF-PROOF-02: the fault no longer names itself -- every verification
    // failure carries the one generic message.
    assert_eq!(
        error.to_string(),
        "proof sidecar rejected: the proof does not verify",
        "{error}"
    );
    // Control: the full path still verifies it with the schema supplied.
    proof
        .verify_with_schema(&image, Some(&schema))
        .expect("full verify with schema");
}

/// INF-PROOF-01: the header path mirrors `verify` on the canonical claim --
/// a sidecar that denies canonical form is refused -- and additionally
/// requires the image to carry the canonical flag.
#[cfg(feature = "json")]
#[test]
fn the_header_path_refuses_a_sidecar_that_denies_canonical_form() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");
    let json = proof.to_json();
    let edited = json.replace("\"canonical\":true", "\"canonical\":false");
    let parsed = Proof::from_json(&edited).expect("parse");
    assert!(!parsed.canonical);
    let error = parsed
        .verify_header(&image)
        .expect_err("a false canonical flag must not pass header triage");
    assert_eq!(error.code(), "infinity/proof");
}

/// INF-PROOF-01: an image whose canonical flag is cleared (and re-hashed so
/// the hash still matches) fails header triage on the flag alone. The flag
/// is a claim, not a proof of canonicality -- only `verify` proves that --
/// but a proof that claims canonical form for an unflagged image is refused.
#[test]
fn the_header_path_refuses_an_image_without_the_canonical_flag() {
    let image = vector("full.ainf");
    assert_ne!(image[8] & 0x01, 0, "fixture carries the canonical flag");
    let meta = validate(&image).expect("validate");
    let mut unflagged = image.clone();
    unflagged[8] &= !0x01;
    let hash = hash_image(&unflagged).expect("re-hash");
    unflagged[16..48].copy_from_slice(&hash);
    let proof = Proof {
        content_hash: hash,
        size: meta.total_size,
        nodes: meta.nodes,
        edges: meta.edges,
        secrets: meta.secrets,
        major: meta.major,
        minor: meta.minor,
        dialect_hash: meta.dialect_hash,
        canonical: true,
        schema_hash: None,
    };
    let error = proof
        .verify_header(&unflagged)
        .expect_err("an unflagged image must not pass header triage");
    assert_eq!(error.code(), "infinity/proof");
    // INF-PROOF-02: the fault no longer names itself -- every verification
    // failure carries the one generic message.
    assert_eq!(
        error.to_string(),
        "proof sidecar rejected: the proof does not verify",
        "{error}"
    );
    // Control: the full check refuses it too (it is not canonical).
    assert!(proof.verify(&unflagged).is_err());
}

/// INF-PROOF-01: the regression probe from the audit -- on a 10 MiB image the
/// header path must run in ~hash time, far below the full verify that pays a
/// decode + re-encode. Allocation is O(1) by construction: `hash_image`
/// feeds the bytes to the hasher in three slices and the header parse
/// allocates nothing, so no allocation in the path scales with image size.
#[test]
fn the_header_path_runs_in_hash_time_on_a_10mib_image() {
    let image = ten_mib_image();
    assert!(image.len() >= 10 << 20, "image is {} bytes", image.len());
    let proof = Proof::issue(&image).expect("issue");
    // Warm up once so codegen / page faults do not dominate either side.
    proof.verify(&image).expect("warm verify");
    proof.verify_header(&image).expect("warm header");
    let mut verify_ns: u128 = 0;
    let mut header_ns: u128 = 0;
    for _ in 0..5 {
        let start = std::time::Instant::now();
        proof.verify(&image).expect("verify");
        verify_ns += start.elapsed().as_nanos();
        let start = std::time::Instant::now();
        proof.verify_header(&image).expect("header");
        header_ns += start.elapsed().as_nanos();
    }
    let verify_ms = verify_ns as f64 / 5.0 / 1e6;
    let header_ms = header_ns as f64 / 5.0 / 1e6;
    println!(
        "INF-PROOF-01: image={} bytes verify_mean={:.2}ms header_mean={:.2}ms ratio={:.2}x",
        image.len(),
        verify_ms,
        header_ms,
        verify_ms / header_ms
    );
    assert!(
        header_ms * 2.0 < verify_ms,
        "header path ({header_ms:.2}ms) must be at least 2x faster than full verify ({verify_ms:.2}ms)"
    );
}

fn ten_mib_image() -> Vec<u8> {
    let payload = vec![0xABu8; 10 << 20];
    let hash = *blake3::hash(&payload).as_bytes();
    let mut module = InfinityModule::new();
    let blob = module.push(Inode::Blob {
        hash,
        size: payload.len() as u64,
        tainted: false,
        media_type: "application/octet-stream".to_string(),
        payload: Some(payload),
    });
    module.set_root(Some(blob));
    encode(&module).expect("encode 10 MiB image")
}

/// INF-PROOF-02: the one fixed verification failure message. Every fault
/// below must produce exactly this `Display`, so a verifier cannot learn
/// which check failed.
const GENERIC_PROOF_FAILURE: &str = "proof sidecar rejected: the proof does not verify";

fn assert_generic_proof_failure(error: &Error) {
    assert_eq!(error.code(), "infinity/proof", "{error:?}");
    assert_eq!(error.to_string(), GENERIC_PROOF_FAILURE, "{error}");
}

/// INF-PROOF-02: `verify_with_schema` used to forward the distinguishing
/// messages from `check()` ("content hash differs" vs "metadata differs"
/// vs "schema hash differs" ...), an oracle for anyone verifying
/// attacker-supplied sidecars. Every fault now collapses to the one
/// generic message; a valid proof still verifies.
#[test]
fn verify_with_schema_collapses_every_fault_to_one_generic_message() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");

    let mut wrong_hash = proof.clone();
    wrong_hash.content_hash[0] ^= 0x01;
    assert_generic_proof_failure(
        &wrong_hash
            .verify_with_schema(&image, None)
            .expect_err("wrong hash"),
    );

    let mut wrong_size = proof.clone();
    wrong_size.size += 1;
    assert_generic_proof_failure(
        &wrong_size
            .verify_with_schema(&image, None)
            .expect_err("wrong size"),
    );

    // A tampered image fails canonical validation before the comparison;
    // that fault is generic too.
    let mut tampered = image.clone();
    tampered[image.len() / 2] ^= 0x01;
    assert_generic_proof_failure(&proof.verify(&tampered).expect_err("tampered image"));

    // A sidecar that denies canonical form.
    let mut noncanon = proof.clone();
    noncanon.canonical = false;
    assert_generic_proof_failure(
        &noncanon
            .verify_with_schema(&image, None)
            .expect_err("non-canonical sidecar"),
    );

    // Schema faults: a different-but-valid schema (wrong hash), a missing
    // companion schema, and a schema supplied to a proof that carries none.
    let image2 = instance(8080);
    let schema = Schema::from_fields(&[("port", TypeSpec::Int)], false)
        .expect("schema")
        .to_bytes()
        .expect("schema bytes");
    let proof_s = Proof::issue_with_schema(&image2, Some(&schema)).expect("issue schema");
    let other_schema = Schema::from_fields(&[("port", TypeSpec::String)], false)
        .expect("other schema")
        .to_bytes()
        .expect("other schema bytes");
    assert_generic_proof_failure(
        &proof_s
            .verify_with_schema(&image2, Some(&other_schema))
            .expect_err("wrong schema hash"),
    );
    assert_generic_proof_failure(
        &proof_s
            .verify_with_schema(&image2, None)
            .expect_err("missing schema"),
    );
    let plain = Proof::issue(&image2).expect("plain");
    assert_generic_proof_failure(
        &plain
            .verify_with_schema(&image2, Some(&schema))
            .expect_err("unexpected schema"),
    );

    // Control: the valid proof still verifies, with and without its schema.
    proof.verify(&image).expect("valid proof");
    proof_s
        .verify_with_schema(&image2, Some(&schema))
        .expect("valid proof with schema");
}

/// INF-PROOF-02: the header triage path had the same oracle as the full
/// check -- it forwarded "content hash differs" / "metadata differs" /
/// "the proof carries a schema hash" / "the image is not marked
/// canonical". Every header fault now collapses to the one generic
/// message, exactly like the full check; over-ceiling claims still pass
/// the `infinity/limit` through (see
/// `the_header_path_refuses_claims_over_the_default_limits`).
#[test]
fn verify_header_collapses_every_fault_to_one_generic_message() {
    let image = vector("full.ainf");
    let proof = Proof::issue(&image).expect("issue");

    let mut tampered = image.clone();
    tampered[image.len() / 2] ^= 0x01;
    assert_generic_proof_failure(&proof.verify_header(&tampered).expect_err("tampered image"));

    let mutations: [fn(&mut Proof); 8] = [
        |p| p.content_hash[0] ^= 0x01,
        |p| p.size += 1,
        |p| p.nodes += 1,
        |p| p.edges += 1,
        |p| p.secrets += 1,
        |p| p.major += 1,
        |p| p.minor += 1,
        |p| p.dialect_hash = p.dialect_hash.wrapping_add(1),
    ];
    for mutate in mutations {
        let mut wrong = proof.clone();
        mutate(&mut wrong);
        assert_generic_proof_failure(&wrong.verify_header(&image).expect_err("wrong sidecar"));
    }

    // A schema-carrying proof and a non-canonical sidecar are refused with
    // the same message, not with the reason.
    let image2 = instance(8080);
    let schema = Schema::from_fields(&[("port", TypeSpec::Int)], false)
        .expect("schema")
        .to_bytes()
        .expect("schema bytes");
    let proof_s = Proof::issue_with_schema(&image2, Some(&schema)).expect("issue");
    assert_generic_proof_failure(
        &proof_s
            .verify_header(&image2)
            .expect_err("schema-carrying proof"),
    );
    let mut noncanon = proof.clone();
    noncanon.canonical = false;
    assert_generic_proof_failure(
        &noncanon
            .verify_header(&image)
            .expect_err("non-canonical sidecar"),
    );

    // Control: the valid proof still passes header triage.
    proof.verify_header(&image).expect("valid proof");
}
