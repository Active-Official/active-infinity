//! Conformance vectors: checked-in bytes with declared expectations.
//!
//! The vector set is part of the wire contract, so it is checked in rather than
//! generated during the test run. `index.txt` files hold the expectations; if
//! the codec or the canonical form changes, regenerating produces a reviewable
//! diff (`cargo run --example generate_vectors`).
//!
//! Coverage is bidirectional, which is the point of a conformance suite:
//!
//! - every checked-in vector must behave as its index line declares;
//! - every failure class declared in `docs/spec/layout.md` must have a vector,
//!   or an entry in [`NON_IMAGE_CLASSES`] saying why no byte image can express
//!   it. A new code cannot land without a vector or an explicit waiver.
//!
//! Valid vectors prove: validation succeeds, the stored content hash matches the
//! index, decoding re-encodes byte-identically, and the zero-copy view agrees
//! with the decoded module. Invalid vectors prove each failure class is
//! rejected with its documented code and no panic, using only the bytes in the
//! repository. Stream vectors run through the shipped `StreamDecoder`, so the
//! frame layer is covered with the same discipline as whole images.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use active_infinity::{
    decode, decode_with, encode, validate_canonical, validate_with, DecodeOpts, InfinityView,
    Limits, StreamDecoder,
};

use sha2::Digest;

/// Failure classes that no input image can trigger, with the reason.
///
/// Everything else must have a vector. Keeping this list explicit means a new
/// error code fails the suite until its author either ships a vector or writes
/// down why the code is unreachable from bytes.
const NON_IMAGE_CLASSES: &[(&str, &str)] = &[
    (
        "infinity/error",
        "FFI fallback when a code cannot be represented; never returned by the codec",
    ),
    (
        "infinity/stream-payload",
        "a complete frame with a kind-inconsistent payload is built in-process by the stream tests; a byte vector would need a recomputed frame checksum",
    ),
    (
        "infinity/invalid-argument",
        "caller-supplied argument (offset, depth, tag) outside its range",
    ),
    (
        "infinity/schema",
        "companion-schema validation failure; not a byte-image class",
    ),
    (
        "infinity/compression",
        "optional zstd transport/storage failure; not a byte-image class",
    ),
    (
        "infinity/store",
        "local content-addressed store failure; not a byte-image class",
    ),
    (
        "infinity/signature",
        "detached signature envelope failure; not a byte-image class",
    ),
    (
        "infinity/proof",
        "proof-sidecar mismatch; the sidecar is not a byte image",
    ),
    (
        "infinity/encode",
        "encoder-side refusal; the bytes it would have produced do not exist",
    ),
    (
        "infinity/encode-dangling",
        "encoder-side refusal; the bytes it would have produced do not exist",
    ),
    (
        "infinity/too-large",
        "requires an image above the 4 GiB address space",
    ),
    (
        "infinity/evaluation",
        "Active evaluator refusal; the module is valid bytes",
    ),
    (
        "infinity/parse",
        "Active source failed to parse; the failure is text-source-only, no byte image can express it",
    ),
    ("infinity/ok", "C ABI status, not a failure class"),
    ("infinity/null-input", "C ABI caller condition"),
    ("infinity/null-output", "C ABI caller condition"),
    ("infinity/null-name", "C ABI caller condition"),
    ("infinity/null-out-len", "C ABI caller condition"),
    ("infinity/out-len-misaligned", "C ABI caller condition"),
    ("infinity/name-too-long", "C ABI caller condition"),
    (
        "infinity/buffer-too-small",
        "C ABI output-negotiation status, not a byte-image class",
    ),
    (
        "infinity/panic",
        "C ABI panic translation, not a byte-image class",
    ),
];

struct Entry {
    name: String,
    expected: String,
    /// Positional values after the expected one (size, hash, counts, ...).
    extra: Vec<String>,
    options: Vec<(String, String)>,
}

impl Entry {
    fn option(&self, key: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    /// `limits=max_nodes:1,max_depth:8` → a `Limits` value.
    fn limits(&self) -> Limits {
        let mut limits = Limits::default();
        let Some(spec) = self.option("limits") else {
            return limits;
        };
        for pair in spec.split(',') {
            let (key, value) = pair
                .split_once(':')
                .unwrap_or_else(|| panic!("{}: malformed limits `{pair}`", self.name));
            let value: u64 = value
                .parse()
                .unwrap_or_else(|_| panic!("{}: limit `{key}` is not an integer", self.name));
            match key {
                "max_nodes" => limits.max_nodes = value as u32,
                "max_edges" => limits.max_edges = value as u32,
                "max_children" => limits.max_children = value as u32,
                "max_fields" => limits.max_fields = value as u32,
                "max_parts" => limits.max_parts = value as u32,
                "max_strings" => limits.max_strings = value as u32,
                "max_string_bytes" => limits.max_string_bytes = value as u32,
                "max_blobs" => limits.max_blobs = value as u32,
                "max_blob_bytes" => limits.max_blob_bytes = value as u32,
                "max_annotations" => limits.max_annotations = value as u32,
                "max_units" => limits.max_units = value as u32,
                "max_types" => limits.max_types = value as u32,
                "max_aux" => limits.max_aux = value as u32,
                "max_numbers" => limits.max_numbers = value as u32,
                "max_secrets" => limits.max_secrets = value as u32,
                "max_secret_bytes" => limits.max_secret_bytes = value as u32,
                "max_extensions" => limits.max_extensions = value as u32,
                "max_extension_bytes" => limits.max_extension_bytes = value as u32,
                "max_extension_payload_bytes" => limits.max_extension_payload_bytes = value as u32,
                "max_prov_entries" => limits.max_prov_entries = value as u32,
                "max_total_bytes" => limits.max_total_bytes = value,
                "max_depth" => limits.max_depth = value as u32,
                other => panic!("{}: unknown limit `{other}`", self.name),
            }
        }
        limits
    }

    fn decode_opts(&self) -> DecodeOpts {
        // Non-canonical vectors deliberately exercise the lenient path: they
        // must decode (the encoder drops their slack on re-encode), so they
        // opt out of the canonical proof explicitly (INF-02). Canonical
        // vectors use the strict default.
        DecodeOpts {
            limits: self.limits(),
            verify_canonical: self.is_canonical(),
            ..DecodeOpts::default()
        }
    }

    /// A valid vector is canonical unless it says otherwise.
    fn is_canonical(&self) -> bool {
        self.option("canonical") != Some("no")
    }

    /// Positional values, starting with the size for valid vectors.
    fn numbers(&self) -> Vec<&str> {
        let mut numbers = vec![self.expected.as_str()];
        numbers.extend(self.extra.iter().map(String::as_str));
        numbers
    }
}

fn vectors_dir(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(kind)
}

fn parse_index(kind: &str) -> Vec<Entry> {
    let path = vectors_dir(kind).join("index.txt");
    let text = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error} (run `cargo run --example generate_vectors`)",
            path.display()
        )
    });
    parse_index_text(kind, &text)
}

/// Parse one index file's text into entries.
///
/// R2-INF-CF-01 rework 3 (review-3 F2): a duplicate name is rejected
/// here, the one shared parse point for the manifest gate, the
/// index/files test and every vector test. Set equality alone let a
/// duplicated line silently drop the vector it replaced -- same line
/// count, same name sets, same on-disk set.
fn parse_index_text(kind: &str, text: &str) -> Vec<Entry> {
    let entries: Vec<Entry> = text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| {
            let mut parts = line.split_whitespace();
            let name = parts
                .next()
                .unwrap_or_else(|| panic!("{kind}: empty index line"))
                .to_string();
            let mut expected = String::new();
            let mut extra = Vec::new();
            let mut options = Vec::new();
            for (index, token) in parts.enumerate() {
                match token.split_once('=') {
                    Some((key, value)) => options.push((key.to_string(), value.to_string())),
                    None if index == 0 => expected = token.to_string(),
                    None => extra.push(token.to_string()),
                }
            }
            Entry {
                name,
                expected,
                extra,
                options,
            }
        })
        .collect();
    let mut seen = BTreeSet::new();
    for entry in &entries {
        assert!(
            seen.insert(entry.name.clone()),
            "{kind}: duplicate index entry {}",
            entry.name
        );
    }
    entries
}

fn read_vector(kind: &str, name: &str) -> Vec<u8> {
    let path = vectors_dir(kind).join(format!("{name}.ainf"));
    fs::read(&path).unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

/// Run `f`, turning a panic into a test failure that names the vector.
fn without_panic<T>(name: &str, f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(_) => panic!("{name} made the codec panic"),
    }
}

#[test]
fn valid_vectors_validate_and_reencode_identically() {
    let entries = parse_index("valid");
    assert!(!entries.is_empty(), "the vector set must not be empty");
    for entry in entries {
        let name = entry.name.as_str();
        let numbers = entry.numbers();
        assert_eq!(numbers.len(), 5, "{name}: size, hash and three counts");
        let expected_size: u64 = numbers[0].parse().expect("size");
        let expected_hash = numbers[1];
        let expected_nodes: u32 = numbers[2].parse().expect("nodes");
        let expected_strings: u32 = numbers[3].parse().expect("strings");
        let expected_blobs: u32 = numbers[4].parse().expect("blobs");
        let bytes = read_vector("valid", name);
        let limits = entry.limits();

        let meta = without_panic(name, || validate_with(&bytes, entry.decode_opts()))
            .unwrap_or_else(|error| panic!("{name} must validate, got {error:?}"));
        assert_eq!(meta.total_size, expected_size, "{name} size");
        assert_eq!(
            active_infinity::ir::hash_hex(&meta.content_hash),
            expected_hash,
            "{name} content hash"
        );
        assert_eq!(meta.nodes, expected_nodes, "{name} node count");
        assert_eq!(meta.strings, expected_strings, "{name} string count");
        assert_eq!(meta.blobs, expected_blobs, "{name} blob count");

        let module = decode_with(&bytes, entry.decode_opts())
            .unwrap_or_else(|error| panic!("{name} must decode, got {error:?}"));

        let view = InfinityView::with_opts(&bytes, entry.decode_opts()).expect("view");
        assert_eq!(view.node_count(), meta.nodes, "{name} view nodes");
        assert_eq!(view.content_hash(), meta.content_hash, "{name} view hash");

        if entry.is_canonical() {
            assert_eq!(encode(&module).unwrap(), bytes, "{name} re-encode");
            validate_canonical(&bytes, limits)
                .unwrap_or_else(|error| panic!("{name} must be canonical, got {error:?}"));
        } else {
            // The encoder drops the unreferenced string, so the image changes —
            // and the image it produces must itself be canonical and stable.
            let canonical = encode(&module).expect("re-encode");
            assert_ne!(canonical, bytes, "{name} must not already be canonical");
            let error = validate_canonical(&bytes, limits)
                .expect_err("a non-canonical image must fail canonical verification");
            assert_eq!(error.code(), "infinity/not-canonical", "{name}");
            validate_canonical(&canonical, limits).unwrap_or_else(|error| {
                panic!("{name}: the re-encoded image must be canonical, got {error:?}")
            });
            let again = decode(&canonical).expect("decode the canonical image");
            assert_eq!(
                encode(&again).unwrap(),
                canonical,
                "{name} canonical fixpoint"
            );
        }
    }
}

#[test]
fn invalid_vectors_are_rejected_with_their_declared_code() {
    let entries = parse_index("invalid");
    // INF-POLY-03: pin the exact count -- the manifest lists 36 invalid
    // vectors. A slack `>=` let a dropped vector pass silently.
    assert_eq!(
        entries.len(),
        36,
        "the invalid set must cover every byte-reachable validation class"
    );
    for entry in entries {
        let name = entry.name.as_str();
        let expected = entry.expected.as_str();
        let bytes = read_vector("invalid", name);
        let limits = entry.limits();
        let canonical_verification = entry.option("verify") == Some("canonical");
        let outcome = without_panic(name, || {
            if canonical_verification {
                validate_canonical(&bytes, limits)
            } else {
                validate_with(&bytes, entry.decode_opts())
            }
        });
        let error = match outcome {
            Ok(_) => panic!("{name} must be rejected but validated"),
            Err(error) => error,
        };
        assert_eq!(
            error.code(),
            expected,
            "{name}: unexpected failure class ({error:?})"
        );
        // Every rejection must be value-free: no payload bytes in the message.
        let message = error.to_string();
        assert!(
            !message.contains("vector-secret"),
            "{name}: the error message leaked payload"
        );
    }
}

#[test]
fn stream_vectors_are_rejected_with_their_declared_code() {
    let entries = parse_index("invalid_stream");
    // INF-POLY-03: pin the exact count -- the manifest lists 12
    // invalid_stream vectors. A slack `>=` let a dropped vector pass silently.
    assert_eq!(
        entries.len(),
        12,
        "the stream set must cover every frame-layer class"
    );
    for entry in entries {
        let name = entry.name.as_str();
        let bytes = read_vector("invalid_stream", name);
        let outcome = without_panic(name, || {
            let mut decoder = StreamDecoder::new();
            decoder.push_bytes(&bytes)?;
            decoder.finish().map(|_| ())
        });
        let error = match outcome {
            Ok(()) => panic!("{name} must be rejected but the decoder accepted it"),
            Err(error) => error,
        };
        assert_eq!(
            error.code(),
            entry.expected,
            "{name}: unexpected failure class ({error:?})"
        );
    }
}

/// The published conformance manifest must list exactly the vectors
/// the indexes list, with the same expected code (for the invalid
/// kinds) or content hash (for `valid`), file hash and size.
///
/// R2-INF-CF-01 rework 1 (F1): the first fix added the `frame_checksum`
/// vector to the index but not to `conformance/manifest.json`, and nothing
/// tied the two together -- a regression remapping the corrupt-frame class
/// still passed `conformance run` and the shell lane, because the case was
/// absent from the manifest the release gate runs. The manifest is the
/// shared oracle for the polyglot lanes, so it must agree with the index
/// case for case, including the file hash and size the manifest pins.
///
/// R2-INF-CF-01 rework 2 (review-2 F1): the rework-1 gate only tied
/// `invalid_stream` to the manifest, so a `valid` or `invalid` vector
/// added to the index and disk but omitted from the manifest stayed
/// green everywhere -- the same silent-oracle failure mode, for 42 of
/// the 54 vectors. The gate now iterates all three kinds and pins the
/// kind-appropriate field as well as the file hash and size.
/// Check one parsed manifest against the vector indexes for all three
/// kinds (`valid`, `invalid`, `invalid_stream`): per kind the manifest
/// and the index must list exactly the same names, and every entry
/// must agree on the file hash and size plus the kind-appropriate
/// field -- `content_hash` for `valid`, `expected_code` for the two
/// invalid kinds. Split out of `the_manifest_and_the_stream_index_agree`
/// so the fixture regression tests below can run the same gate against
/// a manifest that omits a case.
///
/// R2-INF-CF-01 rework 3 (review-3 F1): the gate takes the parsed
/// manifest value, so the fixture tests build the omitted-case manifest
/// in memory -- no temp file, and the panic payload can be asserted.
fn assert_manifest_agrees_with_indexes(manifest: &serde_json::Value) {
    let cases = manifest["cases"]
        .as_array()
        .expect("the manifest must have a cases array");
    for kind in ["valid", "invalid", "invalid_stream"] {
        let mut by_name: BTreeMap<String, (Option<String>, Option<String>, String, u64)> =
            BTreeMap::new();
        for case in cases {
            if case["kind"].as_str() != Some(kind) {
                continue;
            }
            let name = case["name"]
                .as_str()
                .expect("manifest case name")
                .to_string();
            let content_hash = case["content_hash"].as_str().map(str::to_string);
            let expected = case["expected_code"].as_str().map(str::to_string);
            let sha256 = case["sha256"]
                .as_str()
                .expect("manifest sha256")
                .to_string();
            let size = case["size"].as_u64().expect("manifest size");
            assert!(
                by_name
                    .insert(name.clone(), (content_hash, expected, sha256, size))
                    .is_none(),
                "the manifest lists {name} twice"
            );
        }
        let entries = parse_index(kind);
        let indexed: BTreeSet<String> = entries.iter().map(|entry| entry.name.clone()).collect();
        let manifested: BTreeSet<String> = by_name.keys().cloned().collect();
        assert_eq!(
            manifested, indexed,
            "the manifest and the index disagree on {kind} cases"
        );
        for entry in &entries {
            let (content_hash, expected, sha256, size) = &by_name[&entry.name];
            let bytes = read_vector(kind, &entry.name);
            assert_eq!(
                *size,
                bytes.len() as u64,
                "{}: the manifest size disagrees with the checked-in vector",
                entry.name
            );
            let digest = sha2::Sha256::digest(&bytes);
            let actual: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(
                sha256, &actual,
                "{}: the manifest sha256 disagrees with the checked-in vector",
                entry.name
            );
            if kind == "valid" {
                let numbers = entry.numbers();
                let index_size: u64 = numbers
                    .first()
                    .expect("index size")
                    .parse()
                    .expect("index size");
                let index_hash = *numbers.get(1).expect("index content_hash");
                assert_eq!(
                    *size, index_size,
                    "{}: the manifest size disagrees with the index",
                    entry.name
                );
                assert_eq!(
                    content_hash.as_deref(),
                    Some(index_hash),
                    "{}: the manifest content_hash disagrees with the index",
                    entry.name
                );
            } else {
                assert_eq!(
                    expected.as_deref(),
                    Some(entry.expected.as_str()),
                    "{}: the manifest expected_code disagrees with the index",
                    entry.name
                );
            }
        }
    }
}

/// R2-INF-CF02-R1-F2: every polyglot lane pins the manifest's
/// per-kind counts.
///
/// The manifest is the source of truth; each lane's pinned literals
/// must match the counts derived from it, so the next vector cannot
/// land half-updated -- the CF-02 failure mode (Python was updated to
/// 6/36/12 while Julia/R/Fortran/COBOL still pinned 5/35, and the
/// invalid=35 half had been stale since 9616408). The expected counts
/// are derived from the manifest, never hardcoded: adding a vector
/// without updating a lane fails this test. The needles below are the
/// lanes' own assertion expressions, so a lane refactor that changes
/// the assertion syntax fails here too, with the file named -- update
/// the needle table in that case, not the counts.
/// Fortran pins no invalid literal (its invalid count is
/// self-consistent, `invalid_checked` vs `invalid_total`), so only
/// its valid needle is checked.
#[test]
fn polyglot_lane_pins_match_manifest() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/manifest.json");
    let text = fs::read_to_string(&manifest_path).expect("conformance manifest");
    let manifest: serde_json::Value =
        serde_json::from_str(&text).expect("the manifest must parse as JSON");
    let cases = manifest["cases"]
        .as_array()
        .expect("the manifest must have a cases array");
    let count = |kind: &str| cases.iter().filter(|case| case["kind"] == kind).count();
    let valid = count("valid");
    let invalid = count("invalid");
    let invalid_stream = count("invalid_stream");
    let lanes: &[(&str, &[String])] = &[
        (
            "polyglot/python/test_conformance.py",
            &[format!(
                "\"valid\": {valid}, \"invalid\": {invalid}, \"invalid_stream\": {invalid_stream}"
            )],
        ),
        (
            "polyglot/julia/conformance.jl",
            &[
                format!("length(cases) == {valid}"),
                format!("length(invalid_cases) == {invalid}"),
                format!("invalid_checked == {invalid}"),
            ],
        ),
        (
            "polyglot/r/test_conformance.R",
            &[
                format!("length(blocks) != {valid}"),
                format!("length(invalid_blocks) != {invalid}"),
                format!("invalid_checked != {invalid}L"),
            ],
        ),
        (
            "polyglot/fortran/conformance.f90",
            &[format!("checked /= {valid}")],
        ),
        (
            "polyglot/cobol/conformance.cob",
            &[
                format!("ws-total not = {valid}"),
                format!("ws-invalid-total not = {invalid}"),
            ],
        ),
    ];
    for (rel, needles) in lanes {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let lane = fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        for needle in *needles {
            assert!(
                lane.contains(needle.as_str()),
                "{rel} must pin the manifest counts (valid={valid}, invalid={invalid}, invalid_stream={invalid_stream}); missing needle: {needle}"
            );
        }
    }
}

#[test]
fn the_manifest_and_the_stream_index_agree() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/manifest.json");
    let text = fs::read_to_string(&manifest_path).expect("conformance manifest");
    let manifest: serde_json::Value =
        serde_json::from_str(&text).expect("the manifest must parse as JSON");
    assert_manifest_agrees_with_indexes(&manifest);
}

/// Review-2 F1 regression, extended by rework 3 (review-3 F1): a
/// fixture manifest omitting one case must fail the bijection gate --
/// one test per kind. On the rework-1 tree the gate only checked
/// `invalid_stream`, so an omission was silent everywhere the manifest
/// is the oracle (`conformance run`, the shell lane, every polyglot
/// lane); the rework-2 fixture only pinned the `invalid` leg, so a
/// `valid` or `invalid_stream` omission still had no regression
/// control. The gate runs on the manifest value in memory (no temp
/// file). Each test asserts the panic names its own kind -- the
/// omission and the expectation are separate, so a fixture that drops
/// the wrong case fails here instead of passing on another kind's
/// rejection.
fn gate_failure_for_missing_case(kind: &str, name: &str) -> String {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/manifest.json");
    let text = fs::read_to_string(&manifest_path).expect("conformance manifest");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&text).expect("the manifest must parse as JSON");
    let cases = manifest["cases"]
        .as_array_mut()
        .expect("the manifest must have a cases array");
    let before = cases.len();
    cases.retain(|case| {
        !(case["kind"].as_str() == Some(kind) && case["name"].as_str() == Some(name))
    });
    assert_eq!(
        cases.len(),
        before - 1,
        "the fixture must drop exactly one manifest case"
    );
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_manifest_agrees_with_indexes(&manifest)
    }));
    match caught {
        Ok(()) => panic!("the gate passed on a manifest omitting {kind}/{name}"),
        Err(payload) => payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .expect("the gate failure must carry a panic message")
            .to_string(),
    }
}

#[test]
fn the_manifest_gate_catches_a_missing_valid_case() {
    let message = gate_failure_for_missing_case("valid", "simple");
    assert!(
        message.contains("disagree on valid cases"),
        "the gate failed, but not on the valid set: {message}"
    );
}

#[test]
fn the_manifest_gate_catches_a_missing_invalid_case() {
    let message = gate_failure_for_missing_case("invalid", "bad_magic");
    assert!(
        message.contains("disagree on invalid cases"),
        "the gate failed, but not on the invalid set: {message}"
    );
}

#[test]
fn the_manifest_gate_catches_a_missing_invalid_stream_case() {
    let message = gate_failure_for_missing_case("invalid_stream", "frame_magic");
    assert!(
        message.contains("disagree on invalid_stream cases"),
        "the gate failed, but not on the invalid_stream set: {message}"
    );
}

/// Review-4 F1 regression (rework 4): a same-count rename fixture.
/// The omission fixtures only pin the gate against a case
/// disappearing: under a count-only regression (`manifested,
/// indexed` -> `manifested.len(), indexed.len()`) a manifest
/// omission masked by a rename of another case keeps the count, so
/// the gate stays green while a vector silently drops out of the
/// manifest the polyglot lanes use as their oracle. A rename keeps
/// the case count identical and only changes the name set, so it
/// passes under the count-only mutation and fails on the
/// set-equality assert. Each test also asserts the failure names
/// the renamed case's ORIGINAL name, quoted: that name only
/// appears on the index side of the comparison, so the assertion
/// proves the gate compared against the true index for its own
/// kind -- under cross-wired operands (`parse_index(kind)` ->
/// `parse_index("valid")`) the failure names the wrong kind's
/// names instead and the test fails. The count assertion pins the
/// same-count property of the fixture itself. (The quotes matter:
/// `bad_magic_renamed` contains `bad_magic` as a substring, so an
/// unquoted check would pass vacuously under cross-wiring.)
fn gate_failure_for_renamed_case(kind: &str, name: &str, renamed: &str) -> String {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/manifest.json");
    let text = fs::read_to_string(&manifest_path).expect("conformance manifest");
    let mut manifest: serde_json::Value =
        serde_json::from_str(&text).expect("the manifest must parse as JSON");
    let cases = manifest["cases"]
        .as_array_mut()
        .expect("the manifest must have a cases array");
    let before = cases.len();
    let mut renamed_count = 0;
    for case in cases.iter_mut() {
        if case["kind"].as_str() == Some(kind) && case["name"].as_str() == Some(name) {
            case["name"] = serde_json::Value::String(renamed.to_string());
            renamed_count += 1;
        }
    }
    assert_eq!(
        renamed_count, 1,
        "the fixture must rename exactly one manifest case"
    );
    assert_eq!(
        cases.len(),
        before,
        "the fixture must keep the manifest case count"
    );
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_manifest_agrees_with_indexes(&manifest)
    }));
    match caught {
        Ok(()) => panic!("the gate passed on a manifest renaming {kind}/{name}"),
        Err(payload) => payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .expect("the gate failure must carry a panic message")
            .to_string(),
    }
}

#[test]
fn the_manifest_gate_catches_a_renamed_valid_case() {
    let message = gate_failure_for_renamed_case("valid", "simple", "simple_renamed");
    assert!(
        message.contains("disagree on valid cases"),
        "the gate failed, but not on the valid set: {message}"
    );
    assert!(
        message.contains("\"simple\""),
        "the gate failure does not name the original case simple: {message}"
    );
    assert!(
        message.contains("\"simple_renamed\""),
        "the gate failure does not name the renamed case simple_renamed: {message}"
    );
}

#[test]
fn the_manifest_gate_catches_a_renamed_invalid_case() {
    let message = gate_failure_for_renamed_case("invalid", "bad_magic", "bad_magic_renamed");
    assert!(
        message.contains("disagree on invalid cases"),
        "the gate failed, but not on the invalid set: {message}"
    );
    assert!(
        message.contains("\"bad_magic\""),
        "the gate failure does not name the original case bad_magic: {message}"
    );
    assert!(
        message.contains("\"bad_magic_renamed\""),
        "the gate failure does not name the renamed case bad_magic_renamed: {message}"
    );
}

#[test]
fn the_manifest_gate_catches_a_renamed_invalid_stream_case() {
    let message =
        gate_failure_for_renamed_case("invalid_stream", "frame_magic", "frame_magic_renamed");
    assert!(
        message.contains("disagree on invalid_stream cases"),
        "the gate failed, but not on the invalid_stream set: {message}"
    );
    assert!(
        message.contains("\"frame_magic\""),
        "the gate failure does not name the original case frame_magic: {message}"
    );
    assert!(
        message.contains("\"frame_magic_renamed\""),
        "the gate failure does not name the renamed case frame_magic_renamed: {message}"
    );
}

/// Every code in the spec's error table needs a vector or a documented reason.
#[test]
fn every_declared_failure_code_has_a_vector() {
    let mut covered: BTreeSet<String> = BTreeSet::new();
    for kind in ["invalid", "invalid_stream"] {
        for entry in parse_index(kind) {
            covered.insert(entry.expected.trim_end_matches('/').to_string());
        }
    }
    let waived: BTreeSet<&str> = NON_IMAGE_CLASSES.iter().map(|(code, _)| *code).collect();

    let mut missing = Vec::new();
    for code in spec_error_codes() {
        if !covered.contains(&code) && !waived.contains(code.as_str()) {
            missing.push(code);
        }
    }
    assert!(
        missing.is_empty(),
        "docs/spec/layout.md declares codes with no conformance vector: {missing:?}"
    );

    // Keep the waiver list honest: every entry must still be a real code, and
    // must not shadow a vector that actually exists.
    let spec: BTreeSet<String> = spec_error_codes().into_iter().collect();
    for (code, reason) in NON_IMAGE_CLASSES {
        assert!(
            spec.contains(*code),
            "{code} is waived but no longer declared in the spec"
        );
        assert!(
            !covered.contains(*code),
            "{code} is waived but has a vector; drop the waiver"
        );
        assert!(!reason.is_empty(), "{code} needs a reason");
    }
}

/// Every checked-in image must be listed, and every listed image must exist.
#[test]
fn the_index_and_the_vector_files_agree() {
    for kind in ["valid", "invalid", "invalid_stream"] {
        let listed: BTreeSet<String> = parse_index(kind).into_iter().map(|e| e.name).collect();
        let mut on_disk = BTreeSet::new();
        for item in fs::read_dir(vectors_dir(kind)).expect("vector directory") {
            let path = item.expect("directory entry").path();
            if path.extension().and_then(|e| e.to_str()) == Some("ainf") {
                on_disk.insert(
                    path.file_stem()
                        .and_then(|s| s.to_str())
                        .expect("utf-8 stem")
                        .to_string(),
                );
            }
        }
        assert_eq!(
            listed, on_disk,
            "{kind}: index.txt and the checked-in images disagree"
        );
    }
}

/// Review-3 F2 regression: a duplicated index line must fail. Set
/// equality alone let a duplicated line silently drop the vector it
/// replaced, so `parse_index` rejects duplicates at the shared parse
/// point; this test pins the rejection (and its message) directly.
#[test]
fn duplicate_index_lines_are_rejected() {
    let text = "count_bomb infinity/count\ncount_bomb infinity/count\n";
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        parse_index_text("invalid", text)
    }));
    match caught {
        Ok(_) => panic!("parse_index accepted a duplicated index line"),
        Err(payload) => {
            let message = payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .expect("the duplicate rejection must carry a panic message");
            assert!(
                message.contains("duplicate index entry count_bomb"),
                "unexpected duplicate-rejection message: {message}"
            );
        }
    }
}

#[test]
fn every_declared_invalid_class_is_documented_in_the_spec() {
    let spec = read_spec();
    for kind in ["invalid", "invalid_stream"] {
        for entry in parse_index(kind) {
            let code = entry.expected.trim_end_matches('/');
            assert!(
                spec.contains(code),
                "spec must document the failure class {code} ({})",
                entry.name
            );
        }
    }
}

fn read_spec() -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/spec/layout.md"))
        .expect("layout spec")
}

/// The `infinity/...` codes from the spec's error table (§9).
fn spec_error_codes() -> Vec<String> {
    let text = read_spec();
    let start = text
        .find("## 9. Error codes")
        .expect("the spec must keep its error-code section");
    let section = &text[start..];
    let end = section[1..]
        .find("\n## ")
        .map(|index| index + 1)
        .unwrap_or(section.len());
    let section = &section[..end];

    let mut codes = Vec::new();
    let mut current = String::new();
    let mut in_code = false;
    for ch in section.chars() {
        if ch == '`' {
            if in_code && current.starts_with("infinity/") {
                codes.push(current.clone());
            }
            current.clear();
            in_code = !in_code;
        } else if in_code {
            current.push(ch);
        }
    }
    codes.sort();
    codes.dedup();
    assert!(
        codes.len() >= 35,
        "the error table should declare the full code set, found {}",
        codes.len()
    );
    codes
}
