//! Documentation gate.
//!
//! The layout spec is normative: these tests fail the build when the prose and
//! the implementation disagree about the facts that matter to a peer
//! implementer (magic, header size, section order, error codes, roadmap).
//! Cheap to run, and it keeps `docs/spec/layout.md` honest as the format
//! evolves.

use std::fs;
use std::path::Path;

fn repo_path(relative: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

#[test]
fn layout_spec_documents_every_section_in_order() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let mut cursor = 0usize;
    for section in active_infinity::Section::ALL {
        let needle = section.name();
        let position = spec[cursor..]
            .find(needle)
            .unwrap_or_else(|| panic!("layout spec must mention section {needle} after {cursor}"));
        cursor += position + needle.len();
    }
}

#[test]
fn layout_spec_states_the_implemented_constants() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    assert!(
        spec.contains(&format!(
            "header size is {} bytes",
            active_infinity::HEADER_SIZE
        )),
        "spec must state the fixed header size"
    );
    assert!(
        spec.contains("magic is `AINF`"),
        "spec must state the magic"
    );
    assert!(
        spec.contains(&format!(
            "format version is {}",
            active_infinity::FORMAT_MAJOR
        )),
        "spec must state the major version"
    );
    assert!(
        spec.contains("content hash is Blake3-256"),
        "spec must state the hash algorithm"
    );
    assert!(
        spec.contains("0xFFFF"),
        "spec must state the named-unit discriminant"
    );
}

#[test]
fn every_error_code_is_documented() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    for code in [
        "infinity/magic",
        "infinity/version-major",
        "infinity/version-minor",
        "infinity/header-truncated",
        "infinity/header-size",
        "infinity/flags",
        "infinity/reserved",
        "infinity/offset",
        "infinity/truncated",
        "infinity/trailing-bytes",
        "infinity/count",
        "infinity/padding",
        "infinity/hash-mismatch",
        "infinity/dialect",
        "infinity/not-canonical",
        "infinity/string-ref",
        "infinity/node-ref",
        "infinity/utf8",
        "infinity/unknown-unit",
        "infinity/unit-ref",
        "infinity/edge",
        "infinity/cycle",
        "infinity/limit",
        "infinity/stream-magic",
        "infinity/stream-hash",
        "infinity/stream-checksum",
    ] {
        assert!(spec.contains(code), "layout spec must document code {code}");
    }
}

/// Every code `Error::code()` can return is documented in the spec's error
/// table (§9), or carries an explicit waiver.
///
/// This is the reverse of `every_error_code_is_documented`: that test pins a
/// hardcoded list of codes the spec must contain, while this one derives the
/// codes from `src/error.rs` and fails if the implementation grows a code the
/// spec never lists (R2-INF-CF-01: `infinity/stream-checksum` was returned,
/// fatal-classified and unit-tested, yet absent from §9, and the suite stayed
/// green because nothing enumerated the implementation side).
#[test]
fn every_returned_error_code_is_documented_in_section_9() {
    // Codes `Error::code()` may return without a §9 row, with the reason.
    // Empty today: every code the crate returns is in the table. A new entry
    // here must name the code and say why it is not part of the wire contract.
    const UNDOCUMENTED_OK: &[(&str, &str)] = &[];

    let error_source = fs::read_to_string(repo_path("src/error.rs")).expect("error source exists");
    let start = error_source
        .find("pub const fn code(&self)")
        .expect("Error::code must exist");
    let rest = &error_source[start..];
    let end = rest
        .find("\n    pub const fn ")
        .expect("Error::code is followed by another method");
    let code_fn = &rest[..end];
    let mut codes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut chars = code_fn.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' {
            continue;
        }
        let mut literal = String::new();
        for next in chars.by_ref() {
            if next == '"' {
                break;
            }
            literal.push(next);
        }
        if literal.starts_with("infinity/") {
            codes.insert(literal);
        }
    }
    assert!(
        !codes.is_empty(),
        "the code parser must find the Error::code() strings"
    );

    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section_start = spec
        .find("## 9. Error codes")
        .expect("the spec must keep its error-code section");
    let section = &spec[section_start..];
    let section_end = section[1..]
        .find("\n## ")
        .map(|index| index + 1)
        .unwrap_or(section.len());
    let section = &section[..section_end];
    let mut documented: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut current = String::new();
    let mut in_code = false;
    for ch in section.chars() {
        if ch == '`' {
            if in_code && current.starts_with("infinity/") {
                documented.insert(current.clone());
            }
            current.clear();
            in_code = !in_code;
        } else if in_code {
            current.push(ch);
        }
    }

    // Keep the waiver list honest: every entry must still be a real code,
    // and must say why it has no row.
    for (code, reason) in UNDOCUMENTED_OK {
        assert!(
            codes.contains(*code),
            "{code} is waived but Error::code() no longer returns it"
        );
        assert!(!reason.is_empty(), "{code} needs a reason");
    }

    let missing: Vec<&String> = codes
        .iter()
        .filter(|code| {
            !documented.contains(code.as_str())
                && !UNDOCUMENTED_OK
                    .iter()
                    .any(|(waived, _)| *waived == code.as_str())
        })
        .collect();
    assert!(
        missing.is_empty(),
        "Error::code() returns codes with no §9 row: {missing:?}"
    );
}

#[test]
fn readme_states_the_guarantees() {
    let readme = fs::read_to_string(repo_path("README.md")).expect("README exists");
    for phrase in ["canonical", "Blake3", "zero-copy", "secret", "streaming"] {
        assert!(
            readme.to_lowercase().contains(&phrase.to_lowercase()),
            "README must mention {phrase}"
        );
    }
}

#[test]
fn adr_index_lists_every_adr_file() {
    let dir = repo_path("docs/adr");
    let index = fs::read_to_string(dir.join("README.md")).expect("ADR index exists");
    for entry in fs::read_dir(&dir).expect("adr dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("md") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if name == "README.md" {
            continue;
        }
        assert!(index.contains(name), "ADR index must list {name}");
    }
}

#[test]
fn hardening_documents_exist_and_state_their_rules() {
    for doc in [
        "REVIEW-SCOPE.md",
        "RELEASE.md",
        "COMPATIBILITY.md",
        "MIGRATION.md",
        "COMPARISON.md",
        "LOGGING.md",
        "CORPUS.md",
        "RESEARCH-LOG.md",
        "STATUS.md",
        "invariant-map.toml",
    ] {
        let path = repo_path(&format!("docs/hardening/{doc}"));
        assert!(path.exists(), "missing hardening document {doc}");
    }

    let logging = fs::read_to_string(repo_path("docs/hardening/LOGGING.md")).expect("logging");
    assert!(logging.contains("raw 16-byte capability id"));
    assert!(logging.contains("***SECRET***"));
    assert!(logging.contains("correlation"));

    let release = fs::read_to_string(repo_path("docs/hardening/RELEASE.md")).expect("release");
    assert!(release.contains("Active-Official"));
    assert!(release.contains("RatioArtificiosa"));
    assert!(release.contains("cargo yank"));

    let compatibility =
        fs::read_to_string(repo_path("docs/hardening/COMPATIBILITY.md")).expect("compatibility");
    assert!(compatibility.contains("Unknown flags"));
    assert!(compatibility.contains("Deprecation window"));
}

/// CAND-R2-INF-CLI04-R3-F2-R1-A4: the `ci-contract` gate -- the
/// in-tree guard that `cli` and `cli-windows` stay named in the
/// `cli-gate` aggregate (scripts/check_ci_jobs.py, contract items
/// 1-7) -- must be registered in the hardening matrix, in both
/// places: the `[gates]` table of invariant-map.toml and the
/// generated gates table of STATUS.md. The 983 review found the gate
/// unregistered in both; this pin fails if either registration is
/// dropped again.
#[test]
fn ci_contract_gate_is_registered_in_the_hardening_matrix() {
    let map =
        fs::read_to_string(repo_path("docs/hardening/invariant-map.toml")).expect("invariant map");
    assert!(
        map.contains("ci-contract = \"python3 scripts/check_ci_jobs.py\""),
        "invariant-map.toml must register the ci-contract gate with the exact CI command"
    );
    let status = fs::read_to_string(repo_path("docs/hardening/STATUS.md")).expect("status");
    assert!(
        status.contains("| `ci-contract` | `python3 scripts/check_ci_jobs.py` |"),
        "STATUS.md must list the ci-contract gate in the generated gates table"
    );
}

#[test]
fn security_spec_lists_every_invariant() {
    let spec = fs::read_to_string(repo_path("docs/spec/security.md")).expect("security spec");
    for number in 1..=12 {
        let needle = format!("| I-{number} |");
        assert!(
            spec.contains(&needle),
            "security spec must list invariant I-{number}"
        );
    }
}

/// R2-INF-CANON-01 re-review finding #3 / rework 3 finding #6: the
/// "Secret ordering digest" row must name the premise the verifier claim
/// rests on -- the content hash is already a verifier only for a caller
/// who already holds the image -- and the corrected mutating-surface
/// claim: no in-crate service exists, and any embedder that returns a
/// hash for a secret-bearing mutation is an oracle export (the crate
/// ships the mutating primitives -- `InfinityModule::annotate` +
/// `encode`/`content_hash_hex`/`proof` -- only a service is absent).
#[test]
fn security_spec_names_the_secret_ordering_premise() {
    let spec = fs::read_to_string(repo_path("docs/spec/security.md")).expect("security spec");
    assert!(
        spec.contains("for a caller who already holds the image"),
        "security spec must name the caller-must-already-hold-the-image premise for the secret ordering digest"
    );
    assert!(
        spec.contains("No in-crate service"),
        "security spec must state that no in-crate service exists (rework 3 #6)"
    );
    assert!(
        spec.contains("is an oracle export"),
        "security spec must state that an embedder returning a hash for a secret-bearing mutation is an oracle export"
    );
    assert!(
        spec.contains("annotations are redacted, so no secret material enters through them"),
        "security spec must state that annotations are redacted, so no secret material enters through the annotation digest (rework 6 #7)"
    );
    assert!(
        spec.contains("reaches the key through the framed render of that content"),
        "security spec must state that a secret inside an expression's content reaches the key through the framed render (rework 6 #7)"
    );
}

/// R2-INF-CANON-01 rework 3 finding #4: the layout spec must document
/// the annotation key work budget -- the second refusal kind in the
/// ordering pass, not just `MAX_ANNOTATION_KEY_BYTES`.
#[test]
fn layout_spec_documents_the_annotation_key_work_budget() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    assert!(
        spec.contains("MAX_KEY_WORK_BYTES"),
        "layout spec must name the MAX_KEY_WORK_BYTES constant"
    );
    assert!(
        spec.contains("annotation key work"),
        "layout spec must name the annotation key work budget kind"
    );
    assert!(
        spec.contains("Aborted render attempts are charged up to the 1 MiB render budget"),
        "layout spec must state that aborted render attempts are charged to the work budget"
    );
    assert!(
        spec.contains("80 MiB"),
        "layout spec must state the 80 MiB work budget (rework 4 #3)"
    );
    assert!(
        spec.contains("subtree-annotation digest"),
        "layout spec must name the subtree-annotation digest (rework 4 #1)"
    );
    assert!(
        spec.contains("incoming-annotation-reference digest"),
        "layout spec must name the incoming-annotation-reference digest (rework 11 #1)"
    );
    assert!(
        spec.contains("symmetric group"),
        "layout spec must name the symmetric-group canonicalisation of surviving ties (rework 12 F2)"
    );
    assert!(
        spec.contains("MAX_PASS_DIGEST_MEMO_BYTES"),
        "layout spec must name the pass digest memo cap (rework 4 #3)"
    );
    assert!(
        spec.contains("A successful render is charged too when"),
        "layout spec must state that successful renders computed for an annotation signature are charged to the work budget (rework 5 #3)"
    );
    assert!(
        spec.contains("capped incrementally at"),
        "layout spec must state that retained annotation parts are capped incrementally (rework 5 #1)"
    );
    assert!(
        spec.contains("closed over annotation-expression"),
        "layout spec must state that the subtree-annotation digest is closed over annotation-expression edges (rework 5 #2)"
    );
    assert!(
        spec.contains("cycle is refused with `infinity/cycle`"),
        "layout spec must state the annotation-expression cycle policy (rework 5 #2)"
    );
    assert!(
        spec.contains("max_decoded_bytes` alone does not bound the proof"),
        "layout spec must state that max_decoded_bytes alone does not bound the proof (rework 6 #4)"
    );
    assert!(
        spec.contains("64 MiB parts / 80 MiB work + memo envelope"),
        "layout spec must state the 64 MiB parts / 80 MiB work + memo envelope for the proof (rework 6 #4)"
    );
}

/// R2-INF-CANON-01 rework 4 finding #5: the layout spec must state the
/// final pass-memo sharing rule -- a shared subtree is hashed once per
/// pass while its digests fit in the pass memo, and a later walk
/// re-walks the un-memoised nodes past the cap -- not the rework 3
/// root-only rule it supersedes.
#[test]
fn layout_spec_states_the_pass_memo_sharing_rule() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    assert!(
        spec.contains("shares its nodes with later walks through a pass memo"),
        "layout spec must state that a subtree digest walk shares its nodes with later walks"
    );
    assert!(
        spec.contains("past the cap a later walk re-walks the un-memoised nodes"),
        "layout spec must state that a later walk re-walks past the memo cap"
    );
}

#[test]
fn review_program_is_documented_and_has_a_record() {
    let scope = fs::read_to_string(repo_path("docs/hardening/REVIEW-SCOPE.md")).expect("scope");
    for phrase in [
        "## Scope",
        "## Method",
        "## Severity",
        "## Mandatory review triggers",
        "## Cadence",
        "delta review",
        "release candidate",
    ] {
        assert!(scope.contains(phrase), "review scope must contain {phrase}");
    }
    let record = fs::read_to_string(repo_path("REVIEWS.md")).expect("review record");
    assert!(
        record.contains("## Round"),
        "review record must list rounds"
    );
    assert!(
        record.to_lowercase().contains("no new findings"),
        "review record must state convergence"
    );
    assert!(record.contains("| Finding |"), "review record must triage");
}

#[test]
fn performance_baselines_are_checked_in() {
    let perf = fs::read_to_string(repo_path("docs/spec/performance.md")).expect("performance");
    for shape in [
        "wide-64",
        "wide-256",
        "wide-1024",
        "deep-32",
        "deep-128",
        "deep-512",
    ] {
        assert!(
            perf.contains(shape),
            "performance matrix must include {shape}"
        );
    }
    assert!(perf.contains("Regression policy"));
    assert!(perf.contains("Hostile-input DoS budget"));
    let bench = fs::read_to_string(repo_path("benches/codec.rs")).expect("benchmark");
    assert!(bench.contains("deep_module"), "benchmark must cover depth");
    assert!(bench.contains("wide_module"), "benchmark must cover width");
}

#[test]
fn release_and_supply_chain_process_is_operational() {
    let release = fs::read_to_string(repo_path("docs/hardening/RELEASE.md")).expect("release");
    for phrase in [
        "SBOM",
        "signed",
        "reproducib",
        "cargo yank",
        "crates.io",
        "Active-Official",
        "RatioArtificiosa",
        "allowed_signers",
    ] {
        assert!(
            release.contains(phrase),
            "release guide must contain {phrase}"
        );
    }
}

#[test]
fn release_workflow_verifies_the_tag_before_building_the_sbom() {
    // R2-CI-02: the prose test above is phrase-matching — it never reads
    // the workflow. This test guards the workflow text itself, and the
    // ORDER of its steps, not mere string presence: a release that builds
    // the SBOM before verifying the tag, or that never verifies it, must
    // fail the gate. The needles are the executable lines, not the
    // comments: the header and step comments also mention verify_tag.sh,
    // --clobber and ref:, so a bare substring search would pass on prose.
    let workflow =
        fs::read_to_string(repo_path(".github/workflows/release.yml")).expect("release workflow");
    let verify = workflow
        .find("run: scripts/verify_tag.sh")
        .expect("release.yml must invoke scripts/verify_tag.sh");
    let sbom = workflow
        .find("python3 scripts/sbom.py")
        .expect("release.yml must build the SBOM");
    assert!(
        verify < sbom,
        "tag verification must run before the SBOM step"
    );
    assert!(
        workflow.contains("ref: ${{ inputs.tag || github.ref_name }}"),
        "release.yml must check out the tag itself (ref:), never the dispatch branch"
    );
    assert!(
        workflow.contains("Cargo.toml"),
        "release.yml must check the tag version against Cargo.toml"
    );
    let mut uploaded = false;
    for line in workflow.lines() {
        if line.contains("gh release upload") {
            uploaded = true;
            assert!(
                !line.contains("--clobber"),
                "release must never silently replace a release asset (--clobber)"
            );
        }
    }
    assert!(uploaded, "release.yml must upload the SBOM");
}

#[test]
fn migration_comparison_and_compatibility_are_documented() {
    let migration =
        fs::read_to_string(repo_path("docs/hardening/MIGRATION.md")).expect("migration");
    assert!(migration.contains("JSON") && migration.contains("YAML"));
    let comparison =
        fs::read_to_string(repo_path("docs/hardening/COMPARISON.md")).expect("comparison");
    assert!(comparison.contains("Cap'n Proto"));
    assert!(comparison.contains("FlatBuffers"));
    assert!(comparison.contains("gRPC"));
    let compatibility =
        fs::read_to_string(repo_path("docs/hardening/COMPATIBILITY.md")).expect("compatibility");
    for phrase in ["Unknown flags", "Deprecation window", "AINF"] {
        assert!(
            compatibility.contains(phrase),
            "compatibility must contain {phrase}"
        );
    }
}

#[test]
fn status_publishes_residual_risks_and_the_sign_off_block() {
    let status = fs::read_to_string(repo_path("docs/hardening/STATUS.md")).expect("status");
    for phrase in [
        "Residual risks",
        "Maturity sign-off",
        "H0 inventory complete",
        "H9 continuous assurance active",
        "Sign-off",
        // R2-INF-CANON-02 rework 2 F6: the substring-label gap is a
        // documented residual risk, not a silent one.
        "A label containing a whole secret is stored verbatim",
        // New finding CAND-CANON03-RW3-F2: the skeleton false-positive
        // surface is a documented residual risk in STATUS, not a silent one.
        "A short skeleton vetoes unrelated labels",
        // CAND-R2-INF-CLI03-R3-F1-R1-L5 (row 1266): the deny-only
        // store-root test seam is a documented residual risk in STATUS.
        "The shipped CLI reads one test-seam variable in release builds",
    ] {
        assert!(status.contains(phrase), "STATUS must contain {phrase}");
    }
}

#[test]
fn security_policy_states_the_evidence_levels() {
    let security = fs::read_to_string(repo_path("SECURITY.md")).expect("security policy");
    for level in ["**Tested**", "**Fuzzed**", "**Reviewed**", "**Proven**"] {
        assert!(security.contains(level), "SECURITY.md must state {level}");
    }
    assert!(security.contains("not") && security.contains("formally"));
}

/// The three integrity layers are documented together, and the README links the
/// document. A consumer that reads only the README must be able to find out
/// that a hash is not a signature.
#[test]
fn authenticity_layers_are_documented_and_linked() {
    let authenticity =
        fs::read_to_string(repo_path("docs/spec/authenticity.md")).expect("authenticity spec");
    for phrase in [
        "Content hash",
        "Proof sidecar",
        "Signature envelope",
        "does not prove",
        "store get --verify",
        "Store::get_verified",
    ] {
        assert!(
            authenticity.contains(phrase),
            "authenticity must contain {phrase}"
        );
    }
    let readme = fs::read_to_string(repo_path("README.md")).expect("readme");
    assert!(
        readme.contains("docs/spec/authenticity.md"),
        "README must link the authenticity document"
    );
    // The store's own docs must point at both a hash-only and a verified path.
    let store = fs::read_to_string(repo_path("src/store.rs")).expect("store source");
    assert!(store.contains("integrity only"));
    assert!(store.contains("authenticity path"));
    // CAND-R2-INF-CLI03-R3-F4-R1-L3: the store rustdoc must not repeat the
    // stale claim the 973 fix removed from the spec. A failed get has one
    // message; only contains, len, and the success bit remain existence
    // signals. Pin the exact stale phrase, nothing broader: a wider pin
    // would reject accurate prose, the failure mode the L8 lexical pins showed.
    assert!(
        !store.contains("A failed lookup is also an existence oracle"),
        "the store docs must not call a failed lookup an existence oracle"
    );
}

/// A proof and a signature are separate files with separate jobs; the layout
/// spec must say so where it defines the failure classes.
#[test]
fn proof_and_signature_are_distinct_in_the_specs() {
    let layout = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout");
    assert!(layout.contains("Proof sidecars"));
    assert!(layout.contains("never an image"));
    let auth = fs::read_to_string(repo_path("docs/spec/authenticity.md")).expect("auth");
    assert!(auth.contains("authorship"));
    let signature = fs::read_to_string(repo_path("src/signature.rs")).expect("signature source");
    assert!(signature.contains("supply-chain evidence"));
}

/// The streaming spec and the code must agree on the frame-checksum code.
///
/// The frame checksum and the reassembled-module hash are two different
/// codes: a corrupt frame is `infinity/stream-checksum` (a framing fault
/// the sender can retry), while a wrong hash at `End` is
/// `infinity/stream-hash`. The old test asserted the wrong code here.
#[test]
fn the_streaming_spec_names_the_frame_checksum_code() {
    let spec = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/spec/streaming.md"),
    )
    .expect("streaming spec");
    // The sentence wraps across lines; compare on flattened whitespace so
    // the mapping, not the line break, is what the test pins.
    let flat = spec.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("A wrong *frame* checksum is `infinity/stream-checksum`"),
        "the streaming spec must name infinity/stream-checksum for a frame checksum"
    );
    assert!(
        flat.contains("a wrong reassembled-module hash at `End` is `infinity/stream-hash`"),
        "the streaming spec must name infinity/stream-hash for the End hash"
    );
    assert!(
        !spec.contains("wrong checksum is `infinity/hash-mismatch`"),
        "the streaming spec still routes a frame checksum to the image code"
    );
}

/// The section-9 `infinity/stream-hash` row must cover the `End` size mismatch.
///
/// R2-INF-CF-01 rework 1 (F3): the row said only "the reassembled-module
/// hash at `End` disagrees", but the decoder returns `StreamHashMismatch`
/// when `image.len() != End.size` too, before the hash runs -- under the
/// same code on purpose, because a distinct size fault would be a one-bit
/// oracle over the receiver's exact image size. A reimplementer reading
/// section 9 alone must not add a distinct size code.
#[test]
fn the_error_table_row_for_stream_hash_covers_the_end_size() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let row = spec
        .lines()
        .find(|line| line.starts_with("| `infinity/stream-hash`"))
        .expect("the spec must keep its infinity/stream-hash row");
    let flat = row.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("or the `End` size it covers, disagrees"),
        "the stream-hash row must say the End size it covers also disagrees: {row}"
    );
    assert!(
        flat.contains("a distinct size fault would be a one-bit size oracle"),
        "the stream-hash row must say why the size shares the code: {row}"
    );
}

/// The supported-versions table names the line this crate ships.
///
/// A policy page that lists an old major tells reporters the current release
/// is unsupported (audit AI-01).
#[test]
fn security_policy_lists_the_shipped_version_line() {
    let security = fs::read_to_string(repo_path("SECURITY.md")).expect("SECURITY.md exists");
    let manifest = fs::read_to_string(repo_path("Cargo.toml")).expect("Cargo.toml exists");
    let version = manifest
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.split('"').next())
        .expect("the package version is in Cargo.toml");
    let mut parts = version.split('.');
    let major = parts.next().expect("major");
    let minor = parts.next().expect("minor");
    let line = format!("| {major}.{minor}.x | yes |");
    assert!(
        security.contains(&line),
        "SECURITY.md must list `{line}` for version {version}"
    );
}

/// R2-INF-CANON-01 rework 8 finding #4 (MEDIUM): the layout spec must
/// document the 128-edge annotation-depth cap as a wire restriction --
/// the constant, the cap value, the refusal kind, and that the encoder
/// enforces it before the order is derived (so, for the annotation
/// graph, an image the encoder produces is one the decoder accepts --
/// rework 9 finding #6 scopes the claim: `prepare` enforces the
/// caller's `max_annotations` and `exact_image_size` refuses past the
/// caller's `max_total_bytes`, so the agreement covers the annotation
/// graph only). Before this round §7's
/// validation classes and §11's limits never mentioned annotation
/// depth, §6 permitted arbitrary annotation graphs, and a conforming
/// foreign encoder's 129-edge chain was legal per the documented
/// layout but refused here.
#[test]
fn layout_spec_documents_the_annotation_depth_cap() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    assert!(
        spec.contains("MAX_ANNOTATION_SIGNATURE_DEPTH"),
        "layout spec must name the MAX_ANNOTATION_SIGNATURE_DEPTH constant"
    );
    assert!(
        spec.contains("128 annotation edges"),
        "layout spec must state the 128 annotation-edge cap"
    );
    assert!(
        spec.contains("annotation depth"),
        "layout spec must name the annotation-depth refusal kind"
    );
    assert!(
        spec.contains("the encoder refuses"),
        "layout spec must state that the encoder refuses over-cap modules"
    );
    assert!(
        spec.contains("annotation depth (`infinity/limit`"),
        "layout spec must list annotation depth among the §7 validation classes"
    );
}

/// R2-INF-CANON-01 rework 9 finding #5 (LOW): `Limits::max_working_bytes`
/// documents three Kahn passes and the 388 MiB bound -- the rework 8
/// CSR terms (24 bytes per node + 12 per annotation) moved the max
/// shape from 306,208,808 B (~292 MiB) to 406,872,104 B (~388 MiB),
/// and the doc still said "two Kahn passes" and "292 MiB".
#[test]
fn layout_rs_documents_the_three_kahn_passes_and_388_mib_budget() {
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    assert!(
        layout.contains("three Kahn passes"),
        "src/layout.rs must document three Kahn passes, not two"
    );
    assert!(
        layout.contains("388 MiB"),
        "src/layout.rs must state the re-derived 388 MiB working-bytes bound"
    );
    assert!(
        layout.contains("24 bytes per node"),
        "src/layout.rs must name the CSR term (24 bytes per node + 12 per annotation)"
    );
    assert!(
        !layout.contains("292 MiB"),
        "src/layout.rs must not state the stale 292 MiB working-bytes bound"
    );
}

/// R2-INF-CANON-01 rework 9 finding #6 (LOW): the spec overstated the
/// encoder/decoder agreement ("an image this encoder produces is
/// always one this decoder accepts"). `prepare` enforces the caller's
/// `max_annotations` and `exact_image_size` refuses past the caller's
/// `max_total_bytes`, so the agreement covers the annotation graph
/// only: the 128-edge cap is fixed regardless of profile, while every
/// other ceiling is enforced under the profile each side was given.
/// Corrected by CAND-R2-INF-ENC-02-R1-F4 (row 1298): the old wording
/// was false post-ENC-02; the negative assertion below pins it out.
#[test]
fn layout_spec_scopes_the_encoder_produces_claim_to_the_annotation_graph() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Flattened once (CAND-R2-INF-ENC-02-R3-PIN2, row 1315): raw `spec.contains`
    // is wrap-sensitive (a re-wrapped stale sentence passes the negative) and
    // negation-blind ("never enforces ..." contains "enforces ..."), so every
    // assertion below runs on `flat`, not the raw spec.
    let flat = spec.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("This agreement covers the annotation graph only"),
        "layout spec must scope the encoder/decoder agreement to the annotation graph"
    );
    assert!(
        flat.contains("`prepare` enforces the caller's `max_annotations` (via `prepare_with_limits` -> `check_prepared_limits`)"),
        "layout spec must state that `prepare` enforces the caller's `max_annotations`"
    );
    assert!(
        flat.contains("`Limits::max_total_bytes` (via `check_total_bytes`)"),
        "layout spec must state that `exact_image_size` refuses past the caller's `max_total_bytes`"
    );
    assert!(
        flat.contains("past the caller's `max_annotations` ceiling is refused at encode, not encoded"),
        "layout spec must state that a module past the caller's `max_annotations` ceiling is refused at encode"
    );
    assert!(
        !flat.contains("enforces neither `max_annotations` nor `max_total_bytes`"),
        "layout spec must not state the stale post-ENC-02 claim that `prepare` enforces neither ceiling"
    );
    assert!(
        !flat.contains("enforces neither `max_annotations` nor"),
        "layout spec must not state the stale post-ENC-02 claim in any re-wrapped form"
    );
    // CAND-R2-INF-ENC-02-R3-PIN2-R1-F3 (row 1380, LOW, highest-value):
    // the doc comment above quotes the false wording ("an image this
    // encoder produces is always one this decoder accepts") and claims
    // "the negative assertion below pins it out", but the negatives above
    // only cover the `max_annotations`-first "enforces neither" order:
    // replacing the scoped tail with the unscoped "always one this decoder
    // accepts" left this gate green (row-1380 negative control (a)), and
    // neither "never enforces" nor the reversed-order "enforces neither
    // `max_total_bytes` nor" clause was pinned at all. Pin the scoping
    // tail itself (positive, on `flat`: the sentence wraps :883-884, so
    // the raw spec does not contain it) and all three overstatements
    // (negatives, on `flat` like every other assert in this test).
    assert!(
        flat.contains("as far as its annotation graph is concerned, and in no other respect"),
        "layout spec must scope the encoder/decoder agreement to the annotation graph and no further (the tail of the conclusion sentence)"
    );
    assert!(
        !flat.contains("always one this decoder accepts"),
        "layout spec must not state the unscoped claim that an image this encoder produces is always one this decoder accepts"
    );
    assert!(
        !flat.contains("never enforces"),
        "layout spec must not state that `prepare` never enforces the caller's ceilings"
    );
    assert!(
        !flat.contains("enforces neither `max_total_bytes` nor"),
        "layout spec must not state the stale post-ENC-02 claim in the reversed (`max_total_bytes`-first) order"
    );
    // Window check (row 1380, optional): the agreement paragraph -- from
    // "This agreement covers the annotation graph only" (pinned above) to
    // the scoped tail (pinned above) -- must contain exactly one
    // "enforces" (the `prepare` one) and neither "neither" nor "never",
    // so a reverted or contradictory clause anywhere in the paragraph
    // fails this gate even in a re-worded form. Proven live: the whole
    // flattened spec contains "enforces" 7 times, so this count is only
    // meaningful scoped to the paragraph window, never to `flat`.
    let window_start = flat
        .find("This agreement covers the annotation graph only")
        .expect("layout spec must contain the agreement-paragraph anchor");
    let window_end = flat
        .find("in no other respect.")
        .expect("layout spec must contain the scoped tail")
        + "in no other respect.".len();
    let window = &flat[window_start..window_end];
    assert_eq!(
        window.matches("enforces").count(),
        1,
        "the agreement paragraph must contain exactly one `enforces` (the `prepare` one)"
    );
    assert!(
        !window.contains("neither"),
        "the agreement paragraph must not contain a stale `neither` clause"
    );
    assert!(
        !window.contains("never"),
        "the agreement paragraph must not contain a contradictory `never` clause"
    );
    // Symbol checks: the spec names both enforcement fns, so a rename of either
    // must fail this gate instead of leaving the spec naming a dead symbol.
    // The anchor is the FULL column-0 signature (`\nfn name(params) ->
    // Result<()>`), not a bare `fn name(`: a bare `contains("fn
    // check_total_bytes(")` is satisfiable by a `// fn check_total_bytes(`
    // comment at column 0, so a rename plus a leftover comment kept the gate
    // green (CAND-R2-INF-ENC-02-R3-PIN2-R1-F1, row 1378); the full signature
    // cannot appear in such a comment, and the leading `\n` pins column 0.
    // The trailing `(` still matters: `contains("fn check_total_bytes")`
    // also matches a suffix-extended rename (`fn check_total_bytes_renamed`),
    // which control (c) proved stays green; the full signature pins the
    // exact fn name. Row-1378 control: renaming `check_prepared_limits`
    // (def + its call sites) fails this test at the anchored assert.
    // Row 1384 (CAND-R2-INF-ENC-02-R3-DEF1): `check_prepared_limits`
    // widened to `pub(crate)` so `encode_prepared_into` can re-check the
    // prepared counts under the emission limits; the anchor above carries
    // the qualifier, so the column-0 + full-signature properties still
    // hold and the rename control still bites.
    let canonical = fs::read_to_string(repo_path("src/canonical.rs")).expect("canonical.rs exists");
    assert!(
        canonical.contains(
            "\npub(crate) fn check_prepared_limits(prepared: &Prepared, limits: Limits) -> Result<()>"
        ),
        "src/canonical.rs must still define check_prepared_limits (named by the layout spec)"
    );
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("encode.rs exists");
    assert!(
        encode.contains("\nfn check_total_bytes(total: u64, limits: Limits) -> Result<()>"),
        "src/encode.rs must still define check_total_bytes (named by the layout spec)"
    );
    // Call-edge checks (CAND-R2-INF-ENC-02-R3-PIN2-R1-F2, row 1379): the
    // anchored asserts above pin only that the enforcement fns EXIST, so
    // deleting either call site left this gate green (row-1379 negative
    // control (a)). The spec clauses at :787/:791 document a call edge
    // (`prepare_with_limits` -> `check_prepared_limits`,
    // `exact_image_size` -> `check_total_bytes`), so pin the call text
    // itself: deleting the call must fail this test at the assert below.
    // First hop: `prepare` delegates to `prepare_with_limits` with the
    // decoder's defaults (src/canonical.rs:568).
    assert!(
        canonical.contains("prepare_with_limits(module, Limits::default())"),
        "src/canonical.rs `prepare` must delegate to `prepare_with_limits` with the default limits (the first hop of the spec's `prepare` -> `check_prepared_limits` edge)"
    );
    assert!(
        canonical.contains("check_prepared_limits(&prepared, limits)?;"),
        "src/canonical.rs `prepare_with_limits` must call `check_prepared_limits` on the prepared module (the spec's `prepare_with_limits` -> `check_prepared_limits` edge)"
    );
    assert!(
        encode.contains("check_total_bytes(total, limits)?;"),
        "src/encode.rs `exact_image_size` must call `check_total_bytes` on the computed total (the spec's `exact_image_size` -> `check_total_bytes` edge)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC7 (row 1316, LOW, doc-only): docs/spec/layout.md:817
/// mislabelled the re-encode leg's ceiling as `Limits::max_decoded_bytes`.
/// The re-encode leg is bounded by `max_total_bytes` (src/encode.rs:401
/// calls `check_total_bytes`, whose limit is `limits.max_total_bytes` at
/// :413); the decode leg is bounded by `max_decoded_bytes`
/// (src/canonical.rs:1554-1555, src/decode.rs:206). Flattened once (row-1315
/// precedent): the sentence wraps lines, so raw `spec.contains` is
/// wrap-sensitive; every assertion below runs on `flat`, not the raw spec.
#[test]
fn layout_spec_bounds_the_re_encoded_image_by_max_total_bytes() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let flat = spec.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("The re-encoded image itself is bounded by `Limits::max_total_bytes`"),
        "layout spec must bound the re-encoded image by `Limits::max_total_bytes`"
    );
    assert!(
        !flat.contains("re-encoded image itself is bounded by `Limits::max_decoded_bytes`"),
        "layout spec must not state the stale mislabel bounding the re-encoded image by `Limits::max_decoded_bytes`"
    );
    // CAND-R2-INF-ENC-02-R3-DOC7-R1-F3 (row 1383, LOW): the two asserts
    // above pin only the spec PROSE, so reverting `check_total_bytes` to
    // `limits.max_decoded_bytes` (or dropping the proof's call to it) left
    // this gate green while the spec sentence went false. Pin the code fact
    // the prose cites (src/encode.rs:401-413): the limit inside
    // `check_total_bytes` itself must be `limits.max_total_bytes`.
    // The read is scoped to the `check_total_bytes` fn body -- a
    // whole-file `contains` would be satisfiable by a comment elsewhere
    // (row 1379 / row 1526 weakness), so the slice runs from the
    // column-0 fn signature (the same anchor the neighboring test uses)
    // to the fn's column-0 closing brace. The `max_decoded_bytes`
    // negative pins the revert direction named in the row.
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("encode.rs exists");
    let fn_start = encode
        .find("\nfn check_total_bytes(total: u64, limits: Limits) -> Result<()> {")
        .expect("src/encode.rs must still define check_total_bytes");
    let fn_body = &encode[fn_start..];
    let fn_end = fn_body
        .find("\n}")
        .expect("src/encode.rs check_total_bytes must have a column-0 closing brace");
    let check_total_bytes_body = &fn_body[..fn_end];
    assert!(
        check_total_bytes_body.contains("let limit = limits.max_total_bytes;"),
        "src/encode.rs check_total_bytes must bound the re-encoded image by limits.max_total_bytes (the code fact the layout spec cites)"
    );
    assert!(
        !check_total_bytes_body.contains("max_decoded_bytes"),
        "src/encode.rs check_total_bytes must not use the decoded-budget ceiling (a revert to limits.max_decoded_bytes would make the layout spec false)"
    );
}

#[test]
fn layout_spec_states_the_dialect_2_preimage_verbatim() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    assert!(
        spec.contains(active_infinity::layout::DIALECT_CANONICAL_TEXT),
        "layout spec §1.2 must carry the dialect-2 preimage text verbatim, so the prose and the code cannot drift"
    );
    assert!(
        spec.contains("0x680a_e891_0dd6_d098"),
        "layout spec §1.2 must state the dialect-2 golden"
    );
    assert!(
        spec.contains("format 1.2"),
        "layout spec must name format 1.2"
    );
    // R2-INF-ENC-01 rework 2, F2: the descriptor must name the blob rule --
    // the marathon golden test only pins the value, so without this pin a
    // future clause could be dropped from the descriptor while the golden
    // still moved.
    assert!(
        spec.contains("blob-key-hash+size+payload-presence"),
        "layout spec §1.2 must name the blob-table key rule in the dialect descriptor"
    );
    assert!(
        spec.contains("blob-sort-hash+size"),
        "layout spec §1.2 must name the blob-table sort rule in the dialect descriptor"
    );
    assert!(
        spec.contains("blob-merge-adjacent-identical-records"),
        "layout spec §1.2 must name the blob-table merge rule in the dialect descriptor"
    );
    assert!(
        spec.contains("blob-ties-first-occurrence"),
        "layout spec §1.2 must name the blob-table tie rule in the dialect descriptor"
    );
}

#[test]
fn layout_spec_states_the_named_builtin_unit_rule() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Prose wraps, so the pin is on the words, not the line breaks.
    let flat = spec.replace('\n', " ");
    assert!(
        flat.contains(
            "A named unit whose name equals a built-in name (§5.2) is `infinity/unit-ref`; the built-in spelling is reserved"
        ),
        "layout spec §4.7 must state the named-built-in-unit rule verbatim (INF-UNIT-03 §4.7)"
    );
}

#[test]
fn layout_spec_states_the_legacy_1_1_acceptance_and_its_limits() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Prose wraps, so the pins are on the words, not the line breaks.
    let flat = spec.replace('\n', " ");
    assert!(
        flat.contains("the legacy 1.1 and 1.0 dialects"),
        "layout spec §10 must state that the 1.1 and 1.0 dialects stay accepted"
    );
    assert!(
        flat.contains("no migration path"),
        "layout spec must name the classes with no migration path"
    );
    assert!(
        flat.contains("six classes that have no migration path"),
        "layout spec must count six no-migration classes, not five"
    );
    assert!(
        flat.contains("Five of the six classes require editing the source"),
        "layout spec must state that five of the six classes require editing the source"
    );
    assert!(
        flat.contains("public string heap holds an entry equal to a secret-table entry"),
        "layout spec must name the secret-label no-migration class"
    );
    assert!(
        flat.contains("recovery is `redact_image`"),
        "layout spec must give the redact_image recovery for the secret-label class"
    );
    // R2-INF-CANON-02 rework 3 F6: the sixth class names BOTH recoveries
    // (destructive `redact_image`, non-destructive `canonical_redacted`)
    // and states that the lenient decode accepts the class -- the old
    // "refused by both decode modes" wording was false for it.
    assert!(
        flat.contains("non-destructive `canonical_redacted`"),
        "layout spec must name canonical_redacted alongside redact_image for the secret-label class"
    );
    assert!(
        flat.contains("lenient decode accepts such an image"),
        "layout spec must state the lenient decode accepts the secret-label class"
    );
    // R2-INF-CANON-02 rework 3 F5: a redaction collision disambiguates
    // deterministically instead of refusing the recovery.
    assert!(
        flat.contains("deterministic `~N` suffix"),
        "layout spec must state that a redaction collision disambiguates with a deterministic suffix"
    );
    assert!(
        flat.contains("does NOT move the dialect"),
        "layout spec must state the secret-label rule does not move the dialect (non-bump decision)"
    );
    assert!(
        flat.contains("interleaved annotation chains over 128 edges"),
        "layout spec must name the >128-edge no-migration class"
    );
    assert!(
        flat.contains("images with a named unit that spells a built-in name"),
        "layout spec must name the named-builtin-unit no-migration class"
    );
    assert!(
        flat.contains("annotation `Constraint { expr }` closes a cycle with the content graph"),
        "layout spec must name the combined content-and-annotation cycle no-migration class"
    );
    assert!(
        flat.contains("remove or re-point the annotation"),
        "layout spec must give the edit-the-annotation guidance for the cycle class"
    );
    assert!(
        flat.contains("combined content-plus-annotation depth is over 4096"),
        "layout spec must name the combined-depth no-migration class"
    );
    assert!(
        flat.contains("shorten the chain to 128 edges or fewer"),
        "layout spec must give the shorten-the-chain guidance for the >128-edge class"
    );
    assert!(
        flat.contains("annotation key work exceeds 80 MiB"),
        "layout spec must name the annotation-key-work no-migration class"
    );
    assert!(
        flat.contains("consolidate or remove constraint annotations"),
        "layout spec must give the consolidate-or-remove guidance for the key-work class"
    );
    assert!(
        flat.contains("exactly 4096 whose re-encode grows a promoted secret child"),
        "layout spec must name the exactly-4096 promoted-secret-child sub-case of the depth class"
    );
}

#[test]
fn layout_spec_states_the_minor_refusal_rule() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Prose wraps, so the pins are on the words, not the line breaks.
    let flat = spec.replace('\n', " ");
    assert!(
        flat.contains("refuses a newer minor with `infinity/version-minor`"),
        "layout spec §10 must state that an older reader refuses a newer minor with `infinity/version-minor`"
    );
    assert!(
        flat.contains("no skipping of unknown minor features"),
        "layout spec §10 must state there is no skipping of unknown minor features"
    );
}

#[test]
fn release_procedure_requires_freezing_the_outgoing_dialect_golden() {
    let release = fs::read_to_string(repo_path("docs/hardening/RELEASE.md")).expect("release");
    // Step 5 is one long line, so the pins are on the words, not the line breaks.
    let flat = release.replace('\n', " ");
    assert!(
        flat.contains("freeze the outgoing dialect value as a new versioned legacy golden"),
        "RELEASE.md step 5 must require freezing the outgoing dialect value as a new versioned legacy golden before replacing DIALECT_HASH_GOLDEN"
    );
    assert!(
        flat.contains("add it to `is_accepted_dialect()`"),
        "RELEASE.md step 5 must require adding the frozen outgoing golden to is_accepted_dialect()"
    );
}

#[test]
fn compatibility_states_the_store_behaviour_and_the_old_binary_export() {
    // R2-INF-CANON-01 dialect-bump follow-up F4 (MEDIUM): the old
    // "Old images" text claimed a frozen `v1` suite that never existed
    // and that valid vectors re-encode identically on every minor release.
    // The corrected contract pins the store behaviour — a store holding a
    // reserved-spelling image reports it as absent or unreadable, not as
    // invalid but present — and the runbook's old-binary export step.
    let compatibility =
        fs::read_to_string(repo_path("docs/hardening/COMPATIBILITY.md")).expect("compatibility");
    let flat = compatibility.replace('\n', " ");
    assert!(
        flat.contains("absent or unreadable"),
        "compatibility must state how the store reports a reserved-spelling image"
    );
    assert!(
        flat.contains("there is no frozen `v1` suite"),
        "compatibility must state plainly that no frozen v1 suite exists"
    );
    assert!(
        flat.contains("AINF 1.0 is the latest released wire version"),
        "compatibility must name the latest released wire version, 1.0 -- 1.1 never shipped"
    );
    assert!(
        flat.contains("1.1 and 1.2 are unreleased"),
        "compatibility must state that 1.1 and 1.2 are unreleased development formats"
    );
    assert!(
        flat.contains("combined content-plus-annotation depth is over 4096"),
        "compatibility must name the combined-depth no-migration class"
    );
    assert!(
        flat.contains(
            "an annotation `Constraint { expr }` that closes a cycle with the content graph"
        ),
        "compatibility must name the combined content-and-annotation cycle no-migration class"
    );
    assert!(
        flat.contains("edit the annotation and rebuild"),
        "compatibility must give the edit-the-annotation guidance for the cycle class"
    );
    let runbook =
        fs::read_to_string(repo_path("docs/release-runbook.md")).expect("release runbook");
    // The runbook is CRLF: strip the carriage returns first, or a pinned
    // phrase spanning a line break would carry a stray '\r' and never
    // match after flattening (found by the F2 cycle-phrase gate).
    let flat = runbook.replace("\r\n", " ").replace('\n', " ");
    assert!(
        flat.contains("Store migration across a dialect bump"),
        "the release runbook must carry the store-migration section"
    );
    assert!(
        flat.contains("Export every object with the OLD binary"),
        "the runbook must name the old-binary export step"
    );
    assert!(
        flat.contains("The CLI has no migrate command"),
        "the runbook must not imply a migrate command exists"
    );
    assert!(
        flat.contains("annotation `Constraint { expr }` closes a cycle with the content graph"),
        "the runbook must name the combined content-and-annotation cycle no-migration class"
    );
    assert!(
        flat.contains("Edit the annotation and rebuild"),
        "the runbook must give the edit-the-annotation guidance for the cycle class"
    );
    assert!(
        flat.contains("interleaved annotation chains over 128 edges"),
        "the runbook must name the >128-edge no-migration class"
    );
    assert!(
        flat.contains("Shorten the chain to 128 edges or fewer"),
        "the runbook must give the shorten-the-chain guidance for the >128-edge class"
    );
    assert!(
        flat.contains("combined content-plus-annotation depth is over 4096"),
        "the runbook must name the combined-depth no-migration class"
    );
}

#[test]
fn layout_spec_unit_table_matches_the_dialect_preimage_names() {
    // R2-INF-CANON-01 dialect-bump follow-up F5 (MEDIUM): the dialect
    // preimage commits to the built-in name spelling table
    // (`DIALECT_UNIT_NAMES_TEXT`), so the spec's §5.2 table, the
    // `UnitTag::name()` table and the preimage fragment must all agree —
    // a rename in any one of them fails this test instead of shipping
    // silently under the same dialect.
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = spec
        .split("### 5.2 Unit discriminants")
        .nth(1)
        .expect("layout spec must carry the §5.2 unit table");
    let mut rows: Vec<(u32, String)> = Vec::new();
    for line in section.lines() {
        let line = line.trim();
        if !line.starts_with('|') {
            if !rows.is_empty() {
                break;
            }
            continue;
        }
        // The header row and the `|---:|` separator carry no numeric id.
        if line.contains("| Id |") || line.contains("|---:") {
            continue;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // Cells are ["", id, name, id, name, id, name, ""];
        for pair in cells[1..].chunks(2) {
            if pair.len() < 2 {
                continue;
            }
            let (id, name) = (pair[0], pair[1]);
            if id.is_empty() {
                continue; // padding cell on the last row
            }
            if id == "`0xFFFF`" {
                continue; // the named-unit escape hatch, not a built-in
            }
            let id: u32 = id
                .parse()
                .unwrap_or_else(|_| panic!("§5.2 id must be numeric, got {id}"));
            let builtin = active_infinity::UnitTag::from_discriminant(id)
                .unwrap_or_else(|| panic!("§5.2 id {id} must be a built-in discriminant"));
            assert_eq!(
                builtin.name(),
                name,
                "§5.2 row {id} must name the unit {name} spells in code"
            );
            rows.push((id, name.to_string()));
        }
    }
    assert_eq!(
        rows.len(),
        67,
        "§5.2 must list all 67 built-in units, found {}",
        rows.len()
    );
    let mut ids: Vec<u32> = rows.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        (0..=66u32).collect::<Vec<u32>>(),
        "§5.2 must list exactly discriminants 0..=66"
    );
    // Rebuild the preimage fragment from the spec table and compare it
    // with the const, in discriminant order.
    let mut sorted = rows.clone();
    sorted.sort_by_key(|(id, _)| *id);
    let fragment = format!(
        "units:{}",
        sorted
            .iter()
            .map(|(id, name)| format!("{id}={name}"))
            .collect::<Vec<_>>()
            .join(";")
    );
    assert_eq!(
        fragment,
        active_infinity::layout::DIALECT_UNIT_NAMES_TEXT,
        "the §5.2 table must rebuild the dialect preimage's unit-names fragment exactly"
    );
}

#[test]
fn layout_spec_documents_every_structural_refusal_a_legacy_image_can_produce() {
    // R2-INF-CANON-01 dialect-bump follow-up 3 F2 (MEDIUM): the
    // no-migration list in layout spec section 1.2 must cover every
    // structural refusal a stored 1.0/1.1 image can produce -- a refusal
    // with no documented class leaves an operator with a store full of
    // unreadable images and no edit to make. The table below is the
    // enumeration: each (code, class phrase) pair must appear in the
    // section 1.2 no-migration paragraph. `infinity/not-canonical` is in
    // the table for exactly one class: it is the canonical proof, and a
    // proof failure normally HAS a migration path (re-encode) -- but the
    // secret-label shape does not, because the re-encode itself is
    // refused; its recovery is `redact_image`. When a new structural
    // refusal is found, add its row here AND its class to section 1.2.
    // Follow-up 4 F1 (HIGH) + F2 (MEDIUM): the fifth class
    // (annotation key work) and the exactly-4096 Shape B sub-case
    // join the table below.
    // R2-INF-CANON-02 rework 2 F1/F5: the sixth class (secret label)
    // joins the table below.
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let paragraph = spec
        .split("\n\n")
        .find(|p| p.contains("no migration path"))
        .expect("layout spec must carry a no-migration paragraph");
    let flat = paragraph.replace('\n', " ");
    for (code, class) in [
        (
            "infinity/depth",
            "combined content-plus-annotation depth is over 4096",
        ),
        (
            "infinity/depth",
            "exactly 4096 whose re-encode grows a promoted secret child",
        ),
        (
            "infinity/limit",
            "interleaved annotation chains over 128 edges",
        ),
        ("infinity/limit", "annotation key work exceeds 80 MiB"),
        (
            "infinity/unit-ref",
            "images with a named unit that spells a built-in name",
        ),
        (
            "infinity/cycle",
            "annotation `Constraint { expr }` closes a cycle with the content graph",
        ),
        (
            "infinity/not-canonical",
            "public string heap holds an entry equal to a secret-table entry",
        ),
    ] {
        assert!(
            flat.contains(class),
            "layout spec section 1.2 must document the {code} no-migration class ({class})"
        );
    }
}

#[test]
fn compatibility_latest_released_wire_version_matches_the_release_record() {
    // R2-INF-CANON-01 dialect-bump follow-up 3 F3 (MEDIUM): AINF 1.1
    // never shipped -- v2.4.2, the latest release, carries FORMAT_MINOR
    // = 0, and the 1.1/1.2 entries sit under `## Unreleased` in the
    // changelog. The compatibility contract must say 1.0 is the latest
    // released format.
    // R2-INF-CANON-01 dialect-bump follow-up 4 F3 (MEDIUM-LOW): the
    // release-record half of that test was spliced by hard-coded
    // headings -- `split("## 2.4.2")` checked a stale section once a
    // later release was appended after it (the ascending order), and
    // never inspected the newest release when one was inserted before
    // 2.4.0; `.split("## 2.4.0").expect(...)` was dead (split always
    // yields an item). The gate now finds the highest `## X.Y.Z`
    // heading, whatever the section order, and asserts that section's
    // format entry; it no longer asserts that no released section
    // carries a 1.1/1.2 entry -- that historical fact must become false
    // when 1.1 ships. When the next release ships with a new format,
    // update the pinned phrase below to that release's format entry.
    let compatibility =
        fs::read_to_string(repo_path("docs/hardening/COMPATIBILITY.md")).expect("compatibility");
    let flat = compatibility.replace('\n', " ");
    assert!(
        flat.contains("AINF 1.0 is the latest released wire version"),
        "compatibility must state that 1.0 is the latest released wire version, not 1.1"
    );
    assert!(
        flat.contains("1.1 and 1.2 are unreleased"),
        "compatibility must state that 1.1 and 1.2 are unreleased development formats"
    );
    let changelog = fs::read_to_string(repo_path("CHANGELOG.md")).expect("changelog exists");
    // The Unreleased block is the text after the `## Unreleased` heading
    // up to the next `## ` heading (any release), not up to a hard-coded
    // version.
    let unreleased = changelog
        .split("## Unreleased")
        .nth(1)
        .expect("changelog must carry an Unreleased section");
    let unreleased_end = unreleased.find("\n## ").unwrap_or(unreleased.len());
    let unreleased = &unreleased[..unreleased_end];
    assert!(
        unreleased.contains("format is now 1.1"),
        "the Unreleased changelog section must carry the 1.1 format entry"
    );
    assert!(
        unreleased.contains("format is now 1.2"),
        "the Unreleased changelog section must carry the 1.2 format entry"
    );
    // The newest release is the highest `## X.Y.Z` heading by semver.
    // `## CLI 0.3.1` is not a bare version heading (its first token is
    // `CLI`), so it is skipped, not parsed as a release.
    let mut highest: Option<((u32, u32, u32), String)> = None;
    for section in changelog.split("\n## ").skip(1) {
        let first_line = section.lines().next().unwrap_or("");
        let version_token = first_line.split_whitespace().next().unwrap_or("");
        let mut nums = version_token.split('.');
        let parsed = match (nums.next(), nums.next(), nums.next(), nums.next()) {
            (Some(major), Some(minor), Some(patch), None) => {
                match (
                    major.parse::<u32>(),
                    minor.parse::<u32>(),
                    patch.parse::<u32>(),
                ) {
                    (Ok(major), Ok(minor), Ok(patch)) => Some((major, minor, patch)),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(version) = parsed else {
            continue;
        };
        let body = section.split_once('\n').map(|(_, rest)| rest).unwrap_or("");
        let is_highest = match &highest {
            None => true,
            Some((held, _)) => version > *held,
        };
        if is_highest {
            highest = Some((version, body.to_string()));
        }
    }
    let (version, body) = highest.expect("changelog must carry a ## X.Y.Z release section");
    // The phrase spans a line break, and the changelog is CRLF: flatten
    // first, or the pinned phrase carries a stray '\r' and never matches.
    let body = body.replace("\r\n", " ").replace('\n', " ");
    assert!(
        body.contains("the format stayed 1.0"),
        "the newest release section (## {}.{}.{}) must record that the format stayed 1.0",
        version.0,
        version.1,
        version.2
    );
    let dialect_tests = fs::read_to_string(repo_path("tests/dialect_version_tests.rs"))
        .expect("dialect tests exist");
    assert!(
        dialect_tests.contains("produced by the released 2.4.2 encoder (format 1.0,"),
        "the dialect fixture docstring must agree the released 2.4.2 encoder produced format 1.0"
    );
}

/// R2-INF-CANON-03 rework 1, M4: the normative spec (`docs/spec/layout.md`
/// section 3.1) must state the exact fragment rule the encoder implements
/// -- the round-1 review found it contradicting the code (it still said
/// fragments are "still removed from the public string heap" and treated
/// fragment handling in prose as a projection concern, while the code
/// admits below-floor fragments in structural text, refuses any fragment
/// in prose, and admits any fragment in `Str`). The justification for the
/// prose veto must be reviewable in-tree, in the spec text itself -- not
/// by reference to an out-of-tree probe log or fix record.
///
/// Rework 2, F1/F5: the round-2 review found the residual bound false
/// ("at most 3 bytes" -- a Binary join leaks an unbounded joined
/// literal), the rule silent on non-`Interpolate` locators, the
/// "promotion moves each literal part" claim false for a root-published
/// interpolation, and section 6 omitting the fragment veto while
/// claiming the image is "produced by this exact procedure". The gate
/// now pins the per-interpolation/per-text residual, the
/// Interpolate-only fragment sources with the CAND-CANON03-RW1-B1
/// reference, the 1-byte exclusion, the per-image aggregation, and
/// that section 6 states the veto as a procedure step.
#[test]
fn layout_spec_states_the_fragment_veto_rule() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Collapse every whitespace run (the spec wraps lines, so a pinned
    // phrase may span a break): a plain newline flatten leaves the
    // next line's indent behind and the phrase never matches.
    let flat = spec.split_whitespace().collect::<Vec<_>>().join(" ");
    // Rework 3, F-D: the residual assertions below are scoped to the
    // section 3.1 range (from its heading to the next section heading),
    // so the same phrase in section 6 cannot satisfy them. (The OLD
    // global assertions stay as-is; scoping them is the filed
    // CAND-CANON03-RW3-FF, not this round.)
    let section_3_1 = spec
        .split("### 3.1a Reachability")
        .next()
        .expect("layout spec has a section 3.1a heading")
        .split("### 3.1 Kinds")
        .nth(1)
        .expect("layout spec has a section 3.1 heading");
    let flat_3_1 = section_3_1.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("with two exceptions"),
        "layout spec section 3.1 must state that a stored secret fragment is a second exception to verbatim structural names"
    );
    assert!(
        flat.contains("contains a stored fragment of at least 4 bytes"),
        "layout spec section 3.1 must state the 4-byte floor on structural text"
    );
    assert!(
        flat.contains("at least two counted fragment matches from one interpolation"),
        "layout spec section 3.1 must state the chunk-proof rule (rework 2, F4: counting is by occurrences, not distinct texts)"
    );
    assert!(
        flat.contains("a 1-byte fragment never counts toward a combination"),
        "layout spec section 3.1 must state the rework-2 F2 bound (1-byte fragments never count toward a combination)"
    );
    assert!(
        flat.contains("The chunk rule is also applied per image"),
        "layout spec section 3.1 must state the rework-2 F3 per-image aggregation"
    );
    assert!(
        flat.contains("Only `Interpolate` literal parts are fragment sources"),
        "layout spec section 3.1 must state that only Interpolate literal parts are fragment sources (rework 2, F1)"
    );
    assert!(
        flat.contains("CAND-CANON03-RW1-B1"),
        "layout spec section 3.1 must reference the Binary/Unary code fix candidate (rework 2, F1)"
    );
    assert!(
        flat.contains("per interpolation and per text"),
        "layout spec section 3.1 must qualify the below-floor residual per interpolation and per text (rework 2, F1/F5)"
    );
    assert!(
        !flat.contains("a single below-floor fragment (at most 3 bytes)"),
        "layout spec section 3.1 must not keep the false absolute residual bound (rework 2, F1/F5: it is false per interpolation and for Binary joins)"
    );
    assert!(
        flat.contains("Refuse a stored fragment"),
        "layout spec section 6 must state the fragment veto as a step of the canonical procedure (rework 2, F5)"
    );
    assert!(
        flat.contains("`Str` values are checked exactly like `Ident` values"),
        "layout spec section 3.1 must state the Str decision"
    );
    assert!(
        flat.contains("contains a stored fragment of any length, with no floor"),
        "layout spec section 3.1 must state that the prose veto carries no length floor"
    );
    assert!(
        flat.contains("a fragment in prose breaks the canonical fixed point"),
        "layout spec section 3.1 must state, in-tree, why the prose veto carries no floor"
    );
    assert!(
        flat.contains("a single counted below-floor fragment (2-3 bytes) from one interpolation"),
        "layout spec section 3.1 must state the below-floor residual explicitly (per interpolation, rework 3, F-D)"
    );
    // Rework 3, F-D: the accurate residual wording, asserted SCOPED to
    // section 3.1 (see flat_3_1 above) -- the skeleton rule, the
    // per-image 2-byte exclusion and false-positive policy, and the
    // honest residuals (permuted reassembly, split skeleton; plus the
    // split-of-a-fragment residual from new finding CAND-CANON03-RW3-F3,
    // and the skeleton false-positive surface from CAND-CANON03-RW3-F2).
    assert!(
        flat_3_1.contains("The ordered concatenation of an interpolation's literal parts is itself a fragment (the skeleton)"),
        "layout spec section 3.1 must state the skeleton rule (rework 3, F-A)"
    );
    assert!(
        flat_3_1.contains("Two-byte fragments are excluded from the per-image aggregation"),
        "layout spec section 3.1 must state the per-image 2-byte exclusion (rework 3, F-B)"
    );
    assert!(
        flat_3_1.contains("The false-positive policy is stated plainly"),
        "layout spec section 3.1 must state the per-image false-positive policy (rework 3, F-B/F-D)"
    );
    assert!(
        flat_3_1.contains("What no substring rule can catch is a PERMUTED reassembly"),
        "layout spec section 3.1 must state the permuted-reassembly residual honestly (rework 3, F-D)"
    );
    assert!(
        flat_3_1.contains(
            "a skeleton split across heap entries whose parts are all below the per-image floor"
        ),
        "layout spec section 3.1 must state the split-skeleton residual honestly (rework 3, F-D)"
    );
    // New finding CAND-CANON03-RW3-F2: the skeleton false-positive
    // surface and the decide-vs-document outcome (documented, not
    // gated at 4 bytes -- gating it would reopen the F-A "abc" case).
    assert!(
        flat_3_1.contains("The skeleton has its own false-positive surface"),
        "layout spec section 3.1 must state the skeleton false-positive surface (new finding CAND-CANON03-RW3-F2)"
    );
    assert!(
        flat_3_1.contains(
            "The chunk-rule participation of a 2-3 byte skeleton is deliberately NOT gated at 4 bytes"
        ),
        "layout spec section 3.1 must state the decide-vs-document outcome for the skeleton chunk-rule participation (new finding CAND-CANON03-RW3-F2)"
    );
    // New finding CAND-CANON03-RW3-F3: the split-of-a-fragment residual.
    assert!(
        flat_3_1.contains(
            "any fragment/skeleton split across heap entries into pieces that are not whole fragments"
        ),
        "layout spec section 3.1 must state the split-of-a-fragment residual honestly (new finding CAND-CANON03-RW3-F3)"
    );
    assert!(
        flat.contains("The veto is encoder-only"),
        "layout spec section 3.1 must state that the veto is encoder-only"
    );
    assert!(
        !flat.contains("The fragments are still removed from the public string heap"),
        "layout spec section 3.1 must not keep the stale claim that fragments are still removed from the public string heap"
    );
}

/// CAND-CANON03-NF-R1-F1: the fragment veto's scans are bounded by one
/// shared fragment-scan budget and encode is bounded by the default
/// node ceiling and the default output-size ceiling -- the layout spec
/// must state all three, and section 3.1 must record that the work
/// budget half now exists while the ordered-coverage rule remains out
/// of scope. This test ALSO pins docs/spec/performance.md:76 (the
/// `| fragment-scan veto |` row): the scan budget and fragment cap are
/// fixed constants, the node ceiling, and the output-size ceiling --
/// a maintainer must not prune this test as layout-only.
#[test]
fn layout_spec_states_the_fragment_scan_budget() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let flat = spec.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("one shared fragment-scan budget"),
        "layout spec section 6 must state the shared fragment-scan budget (CAND-CANON03-NF-R1-F1)"
    );
    assert!(
        flat.contains("kind \"fragment scan\""),
        "layout spec section 6 must state the fragment-scan refusal kind (CAND-CANON03-NF-R1-F1)"
    );
    assert!(
        flat.contains("the work budget half now exists"),
        "layout spec section 3.1 must record that the work budget now exists while ordered coverage remains out of scope (CAND-CANON03-NF-R1-F1)"
    );
    assert!(
        flat.contains("the default `Limits::max_nodes`"),
        "layout spec section 6 must state the default node ceiling on encode (CAND-CANON03-NF-R1-F1)"
    );
    assert!(
        flat.contains("the default `Limits::max_total_bytes`"),
        "layout spec section 6 must state the default output-size ceiling on encode (CAND-CANON03-NF-R1-F1)"
    );
    assert!(
        !flat.contains("passes `u32::MAX` as the node-count ceiling"),
        "layout spec must not keep the stale u32::MAX node ceiling (CAND-CANON03-NF-R1-F1: prepare passes the default max_nodes now)"
    );
    // CAND-R2-INF-ENC-02-R3-PERF1-R1-F1 (row 1330): performance.md states
    // the same total-bytes ceiling direction as layout.md -- the default
    // path uses the default `Limits::max_total_bytes` ceiling, and only
    // the caller-limits entry points (`encode_with_limits` and
    // `encode_into_with_limits`) enforce the caller's ceiling. The row 1310
    // wording inverted this ("past the caller's ... under
    // `encode_with_limits`"); the pin below fails that wording back.
    // CAND-R2-INF-ENC-02-R3-PERF1-R1-F1-R1-F1 (row 1337): the negative
    // pin used to run on the whole flattened file, so a correct
    // sentence elsewhere in performance.md -- the layout.md:775/:834/:873
    // shape, an image past the caller's `Limits::max_total_bytes`
    // refused before it is allocated -- tripped the gate. Both asserts
    // below now run on the `| fragment-scan veto |` row slice only,
    // extracted once from the flattened text (wrap-robust: the slice
    // runs from the row marker to the row's test name).
    let perf =
        fs::read_to_string(repo_path("docs/spec/performance.md")).expect("performance spec exists");
    let perf_flat = perf.split_whitespace().collect::<Vec<_>>().join(" ");
    let veto_row_start = perf_flat
        .find("| fragment-scan veto |")
        .expect("performance spec must carry the fragment-scan veto row");
    let veto_row_end = perf_flat[veto_row_start..]
        .find("`fragment_scan_is_budgeted`")
        .map(|i| veto_row_start + i + "`fragment_scan_is_budgeted`".len())
        .expect("fragment-scan veto row must name its test");
    let veto_row = &perf_flat[veto_row_start..veto_row_end];
    assert!(
        veto_row.contains("the default `Limits::max_total_bytes` output-size ceiling on the default path (`encode_with_limits` and `encode_into_with_limits` enforce the caller's `Limits::max_total_bytes` instead)"),
        "performance spec must state the default output-size ceiling on the default path and that encode_with_limits and encode_into_with_limits enforce the caller's ceiling instead (CAND-R2-INF-ENC-02-R3-PERF1-R1-F1)"
    );
    assert!(
        !veto_row.contains("output-size ceiling (past the caller's"),
        "performance spec must not keep the inverted total-bytes parenthetical in the fragment-scan veto row (CAND-R2-INF-ENC-02-R3-PERF1-R1-F1)"
    );
    // CAND-R2-INF-ENC-02-R3-PERF1-R1-F2 (row 1331): the scan budget
    // and the fragment cap are fixed constants, not derived from
    // `Limits` -- the pin below fails the clause back if it is
    // dropped, so the wording cannot silently regress to the
    // row-1310 hole (a raised `max_parts` looking as if it raised
    // the cap).
    assert!(
        perf_flat.contains("the scan budget and fragment cap are fixed constants, not derived from Limits"),
        "performance spec must state that the scan budget and fragment cap are fixed constants, not derived from Limits (CAND-R2-INF-ENC-02-R3-PERF1-R1-F2)"
    );
    // CAND-R2-INF-ENC-02-R3-PERF1-R1-F3 (row 1332): the :76 cell named
    // only `encode_with_limits` as the caller-limits entry point, but
    // `encode_into_with_limits` (src/encode.rs:162) is a second one; the
    // pin below fails the node-ceiling parenthetical naming back if it
    // is dropped, so the naming cannot silently regress. (The
    // total-bytes parenthetical naming is pinned by the updated
    // row-1330 assert above.)
    assert!(
        perf_flat.contains("(`encode_with_limits` and `encode_into_with_limits` enforce the caller's `Limits::max_nodes` instead)"),
        "performance spec must name encode_into_with_limits alongside encode_with_limits in the node-ceiling parenthetical (CAND-R2-INF-ENC-02-R3-PERF1-R1-F3)"
    );
}

/// R2-INF-CLI-03 rework 2 (F1): `docs/spec/store.md` records the Windows
/// gap as a documented residual -- on Windows `Store::open` accepts a root
/// any local user can write, because the group- or world-writable check is
/// a mode-bit test and Windows inherits the parent ACL. The Unix pin
/// lives in `tests/marathon_store_tests.rs`
/// (`a_group_or_world_writable_root_is_refused`, Unix arm: a `0o777` root
/// is refused with `infinity/store`); this gate pins the spec side, so the
/// residual cannot drift out of the documentation silently.
/// (CAND-R2-INF-CLI03-R3-F3: the broader residual -- macOS/NFSv4/SMB
/// ACLs and a writable destination parent -- is pinned by
/// `store_spec_states_the_non_posix_acl_residual` below.)
#[test]
fn store_spec_documents_the_windows_writable_root_gap() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    assert!(
        spec.contains("On Windows the group- or world-writable check does not exist"),
        "store spec must record that the writable-root check does not exist on Windows"
    );
    assert!(
        spec.contains("inherits its parent ACL"),
        "store spec must state that a Windows directory inherits its parent ACL"
    );
    assert!(
        spec.contains("documented residual"),
        "store spec must mark the Windows gap as a documented residual"
    );
}

/// CAND-R2-INF-CLI03-R3-F3: the re-check's "closes the window on Unix"
/// claim was false, and the spec carried it. The mode-bit test cannot see
/// non-POSIX ACLs (macOS, NFSv4/SMB) or a writable destination parent, so
/// the residual is broader than Windows. This gate pins the corrected
/// wording on the spec side: the spec states the broader residual and
/// attributes the Linux post-creation defence to two layers, not to
/// the re-check (which catches only pre-creation swaps) and not to the
/// root's mode-bit refusal alone: a planted temp name is refused by
/// the pre-rename identity check regardless of the root's mode, and
/// the Unix residual is only the check-then-rename race. The macOS
/// execution pin lives in
/// `tests/marathon_store_tests.rs`
/// (`a_group_or_world_writable_root_is_refused`, macOS arm).
/// (CAND-R2-INF-CLI03-R3-F3-R1-L6: the CLI-comment half of this pin used
/// to live here and read `cli/active-infinity-cli/src/lib.rs`, a path the
/// package excludes -- `Cargo.toml` `exclude` lists `cli/**` -- so a
/// downstream `cargo test` on the packaged crate panicked at
/// `.expect("cli lib.rs exists")`. That half moved to
/// `cli/active-infinity-cli/tests/cli_tests.rs`
/// (`cli_comment_states_the_non_posix_acl_residual`), which reads the lib
/// source relative to the CLI crate's own manifest. This gate keeps only
/// the `docs/spec/store.md` half, so every path it reads ships in the
/// package.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8: the two lexical pins below were
/// over-broad -- the blanket `forbid(unsafe_code)` ban rejected an accurate
/// cross-reference to the crate attribute (`#![forbid(unsafe_code)]`,
/// `src/lib.rs:61`), and `!spec.contains("closes on Unix")` caught one
/// capitalisation of one wording of the false closure claim. The closure
/// check is now the case-insensitive `spec_carries_the_unix_closure_claim`
/// helper, the unsafe-ban check is the clause-scoped
/// `spec_presents_the_unsafe_ban_as_a_dacl_block` helper, and the intended
/// sentence ("not because it is technically impossible") is pinned
/// positively. The probe test
/// `store_spec_acl_residual_probe_catches_reworded_claims` reintroduces
/// both false claims reworded and confirms the gate fails on them.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F1: the spec's macOS example
/// used to grant the inert `everyone allow write`; the gate now pins
/// the directory permissions via the `add_file` needle below.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2: the "closes on Linux" pin
/// below used to credit the re-check with the post-creation closure.
/// The re-check runs once, after the temp file is created and before
/// the write/rename, so it cannot see a swap after creation; the Linux
/// defence is two layers -- the root's mode-bit refusal and the
/// pre-rename identity check -- and the Unix residual is only the
/// check-then-rename race. The pin is now positive assertions on both
/// layers plus the narrowed residual, and a negative assertion
/// rejecting the re-check attribution.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: the pin below used to
/// credit the root's mode-bit refusal alone with the post-creation
/// closure ("what closes the post-creation swap on Linux is the
/// root's mode-bit refusal"). That "only" is overstated on Unix:
/// cli/active-infinity-cli/src/lib.rs:1610 calls temp_file_still_ours
/// immediately before the rename at :1619, so a planted temp name is
/// refused regardless of root mode. The sentence now says the Unix
/// residual is the check-then-rename race, and the gate pins the
/// narrowed wording verbatim plus the two mechanism needles.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F3: the L7 distinction itself was
/// unpinned -- the old "(the test is `cfg(unix)`)" sentence passed every
/// gate, so a revert stayed green. The gate now forbids the `cfg(unix)`
/// attribution and requires the "blind to ACLs" wording the L7 reword
/// introduced. The negative needle is the core "(the test is `cfg(unix)`"
/// (no closing paren): the pre-L7 CLI comment carries a comma after the
/// backtick, not a paren, so the reviewer's paren-closed needle is
/// vacuous on the real pre-L7 CLI text even after joining (see the CLI
/// pin). Known limit: the negative pin is a literal contains, so
/// a reflow that splits the sentence across two lines would pass it
/// vacuously; the probe below reintroduces the sentence verbatim, and
/// the positive pin is the backstop for a full revert to the pre-L7
/// wording, which drops "blind to ACLs" with it.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5: the create-path half -- the
/// spec's `0700` sentence was mode-bit only, with no sentence saying
/// an inheritable non-POSIX ACL can broaden a root `Store::open`
/// creates. The gate now requires the create-path residual wording
/// below, so dropping that sentence fails the gate.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F5: the L9 scope -- the
/// shared-root residual sentence names Windows, macOS, Linux mounts,
/// NFSv4, and SMB, but the only NFSv4 pin was the bare
/// `spec.contains("NFSv4")`, already satisfied by the blind-spots
/// list, so reverting the sentence to the pre-L9 "on Windows and on
/// macOS" stayed green. The gate now requires all five terms in the
/// one shared-root-residual clause below, and the probe reverts the
/// sentence and drops each term group to prove the pin fires.)
#[test]
fn store_spec_states_the_non_posix_acl_residual() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    assert_store_spec_acl_residual(&spec);
}

/// The assertions of `store_spec_states_the_non_posix_acl_residual`,
/// extracted verbatim so the L8 probe test below can run the exact gate
/// logic against mutated spec text and confirm it fails on a reworded
/// false claim (see `store_spec_acl_residual_probe_catches_reworded_claims`),
/// and on a reverted L9 scope (see the L9-R1-F5 probe cases there).
fn assert_store_spec_acl_residual(spec: &str) {
    assert!(
        spec.contains("mode-bit test only"),
        "store spec must state that the writable-root check is a mode-bit test only"
    );
    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: the narrowed residual --
    // the root's mode-bit refusal is a layer, not the sole block: a
    // planted temp name is refused by the pre-rename identity check
    // regardless of the root's mode, and the Unix residual is only the
    // check-then-rename race. The three pins below are the backstop for
    // a rewrite that drops any part of the narrowed claim (the verbatim
    // pin after them is the backstop for a rewrite of the sentence).
    assert!(
        spec.contains("root's mode-bit refusal"),
        "store spec must still name the root's mode-bit refusal as one layer of the Linux post-creation defence, not the sole block (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1)"
    );
    assert!(
        spec.contains("check-then-rename"),
        "store spec must state that the Unix residual is the check-then-rename race (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1)"
    );
    assert!(
        spec.contains("temp_file_still_ours"),
        "store spec must name the pre-rename identity check that refuses a planted temp regardless of the root's mode (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1)"
    );
    assert!(
        !spec_carries_the_unix_closure_claim(spec),
        "store spec must not keep the false 'closes on Unix' claim in any wording"
    );
    assert!(
        !spec_carries_the_recheck_postcreation_closure_claim(spec),
        "store spec must not claim the re-check closes the post-creation swap"
    );
    // CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1: the corrected sentence,
    // pinned verbatim after whitespace normalization. Asserted AFTER
    // the closure and re-check pins, so the probe's insertions inside
    // this sentence still fail at those pins first.
    let normalized_spec = spec_normalized(spec);
    let corrected = spec_normalized(CORRECTED_POSTCREATION_SENTENCE);
    assert!(
        normalized_spec.contains(corrected.as_str()),
        "store spec must state the corrected post-creation residual sentence verbatim (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1)"
    );
    assert!(
        spec.contains("macOS"),
        "store spec must name macOS among the mode-bit blind spots"
    );
    assert!(
        spec.contains("add_file"),
        "store spec must name the macOS directory permissions (add_file) in the ACL grant, not the inert 'write' grant"
    );
    assert!(
        spec.contains("NFSv4"),
        "store spec must name NFSv4 mounts among the mode-bit blind spots"
    );
    // CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F5 (row 1287): the L9 scope,
    // clause-scoped. The bare `spec.contains("NFSv4")` pin above is
    // satisfied by the blind-spots list (`docs/spec/store.md:53`), so
    // reverting the shared-root sentence to the pre-L9 "on Windows and
    // on macOS" left this gate green -- the L9 scope was unpinned. The
    // helper requires all five terms in the ONE clause that carries
    // both "shared root" and "documented residual" (the sentence at
    // `docs/spec/store.md:70-71`), so no other sentence can satisfy it.
    assert!(
        spec_shared_root_residual_names_all_platforms(spec),
        "store spec must name Windows, macOS, Linux mounts, NFSv4, and SMB in the shared-root residual clause (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F5)"
    );
    assert!(
        spec.contains("writable parent directory"),
        "store spec must name a writable destination parent among the mode-bit blind spots"
    );
    assert!(
        spec.contains("policy choice"),
        "store spec must state that declining the DACL read is a policy choice, not a technical block"
    );
    assert!(
        spec.contains("not because it is technically impossible"),
        "store spec must state that declining the DACL read is not because it is technically impossible"
    );
    assert!(
        !spec_presents_the_unsafe_ban_as_a_dacl_block(spec),
        "store spec must not present the unsafe ban as a technical block on the DACL read"
    );
    assert!(
        !spec.contains("(the test is `cfg(unix)`"),
        "store spec must not keep the pre-L7 misattribution (the test is `cfg(unix)`)"
    );
    assert!(
        spec.contains("blind to ACLs"),
        "store spec must state that the mode-bit test is blind to ACLs on macOS"
    );
    assert!(
        spec.contains("The `0700` is the mode bits only"),
        "store spec must state that the 0700 creation mode is the mode bits only"
    );
    assert!(
        spec.contains("The create-path broadening stays a documented residual"),
        "store spec must state that the create-path ACL broadening stays a documented residual"
    );
    assert!(
        spec.contains("Every write re-checks the root after the scratch file is created"),
        "store spec must state that every write re-checks the root after the scratch file is created (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6)"
    );
    assert!(
        spec.contains("The window between the last re-check and the link itself stays a documented residual"),
        "store spec must state that the window between the last re-check and the link stays a documented residual (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6)"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F1 (row 1284): the bounded-scope
    // correction. The old sentence ("bounded because a substituted object
    // fails the content-hash check") scoped the bound to the whole shared
    // root; the hash check bounds only the bytes `get` returns, and a
    // shared root can still deny service and plant `<hash>.sig`. The
    // negative pin refuses the old sentence in any surrounding prose;
    // the two verbatim pins (after whitespace normalization, like
    // CORRECTED_POSTCREATION_SENTENCE above) pin the corrected wording
    // in both bullets it spans. Any drift in the corrected claim fails
    // the gate without editing the gate.
    assert!(
        !spec.contains("bounded because a substituted object fails the content-hash check"),
        "store spec must not keep the unscoped 'bounded because a substituted object fails the content-hash check' claim (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F1)"
    );
    let corrected_bounded_scope = spec_normalized(CORRECTED_BOUNDED_SCOPE);
    assert!(
        normalized_spec.contains(corrected_bounded_scope.as_str()),
        "store spec must state the corrected bounded-scope wording verbatim (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F1)"
    );
    let corrected_first_writer = spec_normalized(CORRECTED_FIRST_WRITER);
    assert!(
        normalized_spec.contains(corrected_first_writer.as_str()),
        "store spec must state the corrected first-writer-wins wording verbatim (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F1)"
    );
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L8: splits lowercased spec text into clauses
/// for the three helpers below. Clauses end at ". ", "! ", "? " and ";" (a
/// bare "." does not split, so `src/lib.rs` stays one clause). A physical
/// line break is NOT a clause boundary: the spec is hard-wrapped at ~80
/// columns, so a claim split over two lines stays one clause
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1: the old split on '\n' let the
/// exact historical claim back in wrapped -- "The re-check closes / on
/// Unix stays open there" -- because neither half carries "closes" and
/// "unix" together). Newlines are joined to spaces before the
/// sentence-terminator split, and every clause is whitespace-normalized
/// (split_whitespace + join), so wrapping is invisible to the helpers.
/// (The old ".\n" / "!\n" / "?\n" replaces are gone: after the join no
/// newline remains for them to match.)
fn spec_clauses(lower: &str) -> Vec<String> {
    lower
        .replace('\n', " ")
        .replace(". ", "\n")
        .replace("! ", "\n")
        .replace("? ", "\n")
        .replace(';', "\n")
        .split('\n')
        .map(|clause| clause.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F7 (row 1283): the three cases
/// `spec_clauses` must get right, pinned directly. The normalization
/// (newlines joined to spaces before the split, every clause
/// whitespace-normalized) landed in row 1277 (F1); this test is what
/// proves it is still there -- revert it and the wrapped case fails
/// (negative control N1). Dot-in-path: the "." inside `src/lib.rs`
/// is not a boundary, so the path stays one clause. Wrapped
/// sentence: a sentence wrapped across a line break stays one clause
/// -- the "\n" is joined to a space, not a boundary. EOF: a sentence
/// at end-of-file, with no trailing boundary, is still a clause.
#[test]
fn spec_clauses_dot_in_path_wrapped_sentence_and_eof() {
    assert_eq!(
        spec_clauses("see src/lib.rs for the rule. next sentence"),
        vec![
            "see src/lib.rs for the rule".to_string(),
            "next sentence".to_string()
        ],
        "dot-in-path: the '.' inside src/lib.rs must not split the clause"
    );
    assert_eq!(
        spec_clauses("the re-check closes\non unix stays open there. next"),
        vec![
            "the re-check closes on unix stays open there".to_string(),
            "next".to_string()
        ],
        "wrapped sentence: a line break must not split the clause"
    );
    assert_eq!(
        spec_clauses("first sentence. final claim without terminator"),
        vec![
            "first sentence".to_string(),
            "final claim without terminator".to_string()
        ],
        "EOF: a sentence with no trailing boundary is still a clause"
    );
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1: whitespace-normalized text for
/// the verbatim pin below: every run of whitespace (spaces, newlines
/// from the spec's ~80-column hard wrap, tabs) collapses to one space,
/// so a reflow can never defeat the pin.
fn spec_normalized(spec: &str) -> String {
    spec.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1: the corrected post-creation
/// residual sentence, pinned verbatim (after whitespace normalization)
/// in `assert_store_spec_acl_residual`. The whole corrected BULLET was
/// considered first and rejected: the bullet also carries the
/// "(it forbids `unsafe` in its own code ...)" parenthetical, which the
/// L8 design explicitly permits rewording as an accurate cross-reference
/// ("see `#![forbid(unsafe_code)]` in `src/lib.rs:61`", the probe's
/// passing case), so a whole-bullet verbatim pin would refuse accurate
/// prose the gate must accept. This sentence is the largest verbatim
/// unit compatible with that allowance: any drift in the corrected
/// claim fails the gate without editing the gate.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: the sentence used to
/// credit the root's mode-bit refusal alone with closing the swap on
/// Linux; a planted temp name is refused by the pre-rename identity
/// check regardless of the root's mode, so the Unix residual is only
/// the check-then-rename race.)
const CORRECTED_POSTCREATION_SENTENCE: &str = concat!(
    "The post-creation temp-name swap stays open there, the same residual as on Windows: ",
    "the CLI's re-check catches only a swap that happened before the temp file was created, ",
    "and on Linux a planted temp name is refused by the CLI's pre-rename ",
    "identity check (`temp_file_still_ours` in `cli/active-infinity-cli/src/lib.rs`, ",
    "called immediately before the rename) regardless of the root's mode -- the root's ",
    "mode-bit refusal is a layer, not the sole block: it refuses a group- or ",
    "world-writable root, so another user cannot plant the temp name inside the root ",
    "in the first place -- and the Unix residual is only the check-then-rename race, ",
    "a swap landing between the check and the rename."
);

/// CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F1 (row 1284): the corrected
/// bounded-scope wording, pinned verbatim (after whitespace
/// normalization) in `assert_store_spec_acl_residual`. The old sentence
/// ("bounded because a substituted object fails the content-hash check
/// and `get` reports it as absent or unreadable") presented the hash
/// check as bounding the whole shared root; the corrected wording scopes
/// it to the bytes `get` returns and states the two things it does not
/// bound -- availability (unlink, a mismatched occupant blocking `put`
/// permanently) and evidence (`<hash>.sig` is not content-addressed, so
/// a planted envelope is what `get_signature` returns and authenticity
/// requires `get_verified` with a pinned key). The three sentences are
/// one const because they are one claim-set: dropping any one of them
/// re-opens the gap the row names.
const CORRECTED_BOUNDED_SCOPE: &str = concat!(
    "The bound is an integrity bound only: the content-hash check bounds ",
    "only the bytes `get` returns -- a substituted object fails the check ",
    "and `get` reports it as absent or unreadable. It does not bound ",
    "availability or evidence: a shared root can deny service (an object ",
    "can be unlinked, and a mismatched occupant at an object path blocks ",
    "`put` permanently, since there is no delete or repair API) and can ",
    "plant `<hash>.sig`, which is not content-addressed -- an envelope ",
    "planted before the publisher stores theirs, or after unlinking the ",
    "publisher's, is the envelope `get_signature` returns. Envelope ",
    "presence is therefore not evidence of authorship: authenticity ",
    "requires `get_verified` with a pinned key.",
);

/// CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F1 (row 1284): the corrected
/// first-writer-wins wording for the one-envelope bullet, pinned verbatim
/// (after whitespace normalization) in `assert_store_spec_acl_residual`.
/// The old bullet ("refused rather than replacing evidence a reader may
/// have pinned") read as root-trust-independent; the corrected sentence
/// says who wins the race -- whoever writes `<hash>.sig` first -- and
/// that a planted envelope blocks the publisher's `put_signed`
/// permanently.
const CORRECTED_FIRST_WRITER: &str = concat!(
    "That is first-writer-wins, not root-trust-independent: whoever writes ",
    "`<hash>.sig` first -- publisher or an attacker on a shared root -- owns ",
    "the envelope `get_signature` returns, and the planted envelope blocks ",
    "the publisher's `put_signed` permanently.",
);

/// CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F6 (row 1282, option A): the probe's
/// mutation anchors as named constants. Each is a verbatim fragment of
/// the hard-wrapped live spec (`docs/spec/store.md`; line numbers are
/// the base-3481419 locations -- the spec's own text is the authority,
/// not the number). The probe mutates the live spec by `replacen` on
/// these fragments, so a reword or reflow that moves or splits one used
/// to fail at a "probe setup" `assert_ne!`, which reads like a gate bug
/// while saying nothing about what changed. `assert_probe_anchors_current`
/// (below) now checks every anchor up front and fails with the constant
/// name and the spec line to update instead; the `assert_ne!` guards
/// stay as backstops. Decision (row 1282): option A over option B
/// (a self-contained fixture spec for the probe). A fixture would
/// duplicate the whole pinned spec surface into the test -- every pin
/// the gate checks would need a shadow copy -- and that copy would
/// itself drift from the live spec, so the probe would stop proving
/// anything about the shipped text unless a live-file baseline check
/// re-proved it, which is the property option A keeps directly. The
/// six anchors (ten `replacen` sites; the residual anchor is also
/// the prefix of both replacement strings, and the shared-root-scope
/// anchor is the needle of all three L9-R1-F5 cases):
/// - `PROBE_ANCHOR_RESIDUAL` -- `docs/spec/store.md:58`, 2 needles + 2
///   replacement prefixes (closure loop, re-check-post-creation loop).
/// - `PROBE_ANCHOR_BLIND` -- `docs/spec/store.md:53`, 2 needles
///   (cfg(unix) restoration, blind-to-ACLs drop).
/// - `PROBE_ANCHOR_0700` -- `docs/spec/store.md:90`, 1 needle
///   (create-path rewording).
/// - `PROBE_ANCHOR_RECHECK` -- `docs/spec/store.md:26`, 1 needle
///   (re-check-sentence rewording).
/// - `PROBE_ANCHOR_PAREN` -- `docs/spec/store.md:65`, 1 needle
///   (accurate cross-reference passing case).
/// - `PROBE_ANCHOR_SHARED_ROOT_SCOPE` -- `docs/spec/store.md:71`, 3 needles
///   (L9 revert, NFSv4/SMB drop, Linux drop -- row 1287).
///
/// The appended probe cases (`format!("{spec}\n{wording}\n")`) carry no
/// anchor and are unaffected. The gate's own pins in
/// `assert_store_spec_acl_residual` are NOT anchors -- they are the
/// property under test -- and are untouched by this row.
const PROBE_ANCHOR_RESIDUAL: &str = "stays open there, the same residual as on Windows";
const PROBE_ANCHOR_BLIND: &str = "but on macOS it is blind to ACLs, so an";
const PROBE_ANCHOR_0700: &str = "The `0700` is the mode bits only";
const PROBE_ANCHOR_RECHECK: &str =
    "Every write re-checks the root after the scratch file is created";
const PROBE_ANCHOR_PAREN: &str =
    "(it forbids `unsafe` in its own code and adds no new dependency for this)";
const PROBE_ANCHOR_SHARED_ROOT_SCOPE: &str =
    "on Windows, macOS, and Linux mounts with non-POSIX ACLs (NFSv4/SMB)";

/// CAND-R2-INF-CLI03-R3-F3-R1-L8: the false "closes the window on Unix"
/// claim, in every wording the gate must catch. The old
/// `!spec.contains("closes on Unix")` pin caught one capitalisation of one
/// wording only, and even a three-needle list misses combinations ("closes
/// the window on every Unix" passed the first revision of this fix -- the
/// fix-level control FC1a caught it). The claim is matched on its shape,
/// per clause (clauses are whitespace-normalized and line breaks are not
/// boundaries -- see `spec_clauses`). Two arms:
/// - "closes" + a closure platform ("unix", "macos", "darwin"), with NO
///   scope word required (the historical claim had no "window" word; the
///   old SCOPE list -- "the window", "every", "all", "each" -- is gone,
///   which also removes the substring false positives it caused, e.g.
///   "everyone" containing "every"). The platform must be the one
///   "closes" is predicated of: the first whole-word platform name after
///   the first "closes" in the clause decides
///   (`closes_on_closure_platform` below -- platforms unix, macos,
///   darwin, linux, windows). That covers "closes the window on Unix"
///   (with or without "That"), "closes on every Unix", "closes the
///   window on every Unix", "closes on Unix", "Closes the Unix window",
///   and "The re-check closes the window on macOS", in any capitalisation
///   (the spec is lowercased first; the appended all-capitals probe case
///   pins this, row 1280, F4). The corrected wording carries no
///   "closes" predicated of any platform at all
///   (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: it states the Unix
///   residual as the check-then-rename race), so it matches nothing --
///   and neither does accurate prose that names Unix only in a contrast
///   ("The re-check closes on Linux, but on Unix a chmod +a "everyone
///   allow write" grant leaves 0755 and is still accepted").
/// - "closed" / "closing" + "on unix" / "on macos" / "on darwin" later
///   in the same clause, in that order. The bare "closed" + platform
///   co-occurrence is deliberately NOT used: the shipped spec's own
///   accurate sentence ("the Win32 `GetFileInformationByHandle` route
///   is closed too ... the other non-Unix `root_identity` arm",
///   `docs/spec/store.md:130`) carries "closed" and "unix" in one
///   clause, so bare co-occurrence would refuse the shipped spec. The
///   "on <platform>" tie is what distinguishes the closure claim
///   ("The window is closed on Unix by the re-check") from that
///   sentence ("closed too", no "on <platform>" after it).
///
/// Known limits, by design: a claim that hides the object behind a
/// pronoun ("the re-check closes it") or splits the re-check and the
/// "closes" across two clauses is not caught; neither is a claim that
/// fronts the platform ("On Unix the re-check closes the window") or
/// names Linux first after "closes" ("The re-check closes on Linux and
/// on Unix") -- see `closes_on_closure_platform`. The verbatim pin on the
/// corrected sentence in `assert_store_spec_acl_residual` is the backstop
/// for a rewrite of that sentence, and the positive pins on the
/// check-then-rename race and `temp_file_still_ours` are backstops only
/// against a rewrite that drops the narrowed mechanism
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1). Neither is a backstop
/// against an ADDED false claim, which keeps those pins intact
/// (row 1279, F3) -- the negative pin above is the only guard for added claims.
fn closes_on_closure_platform(clause: &str) -> bool {
    const CLOSURE_PLATFORM: [&str; 3] = ["unix", "macos", "darwin"];
    const OTHER_PLATFORM: [&str; 2] = ["linux", "windows"];
    let Some(rest) = clause.split("closes").nth(1) else {
        return false;
    };
    rest.split_whitespace()
        .map(|token| token.trim_matches(|c: char| !c.is_alphanumeric()))
        .find(|word| CLOSURE_PLATFORM.contains(word) || OTHER_PLATFORM.contains(word))
        .is_some_and(|word| CLOSURE_PLATFORM.contains(&word))
}

fn spec_carries_the_unix_closure_claim(spec: &str) -> bool {
    const PLATFORM_ON: [&str; 3] = ["on unix", "on macos", "on darwin"];
    let lower = spec.to_lowercase();
    spec_clauses(&lower).iter().any(|clause| {
        (clause.contains("closes") && closes_on_closure_platform(clause))
            || ["closed", "closing"].iter().any(|verb| {
                clause
                    .split(*verb)
                    .skip(1)
                    .any(|rest| PLATFORM_ON.iter().any(|platform| rest.contains(platform)))
            })
    })
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2: the false "the re-check closes
/// the post-creation swap" claim, in the wordings the gate must catch.
/// The re-check runs once, after the temp file is created and before
/// the write/rename, so it cannot see a swap after creation; the
/// corrected spec credits the pre-rename identity check instead, and
/// states the Unix residual as the check-then-rename race. The claim
/// is matched on its shape, per clause: a clause that has the re-check
/// closing something ("re-check closes" / "recheck closes", adjacent)
/// AND names the post-creation swap. That covers "the re-check closes
/// the post-creation swap", "the CLI's re-check closes the
/// post-creation temp-name swap", and the shipped-then-reverted "the
/// post-creation temp-name swap the CLI's re-check closes on Linux", in
/// any capitalisation (the spec is lowercased first). The corrected
/// sentence does not match: its re-check "catches only a swap that
/// happened before the temp file was created", and it carries no "closes"
/// predicated of the re-check at all -- the sentence refuses a planted
/// temp by the identity check and states the Unix residual as the
/// check-then-rename race.
/// Known limits, by design: a claim that hides the object behind a
/// pronoun ("the re-check closes it") or splits the re-check and the
/// "closes" across two clauses is not caught; the positive pins on the
/// check-then-rename race and the identity check are backstops only
/// against a rewrite that drops the narrowed mechanism, not against an
/// ADDED false claim (row 1279, F3) -- the negative pin above is the
/// only guard for added claims.
fn spec_carries_the_recheck_postcreation_closure_claim(spec: &str) -> bool {
    let lower = spec.to_lowercase();
    spec_clauses(&lower).iter().any(|clause| {
        clause.contains("post-creation")
            && (clause.contains("re-check closes") || clause.contains("recheck closes"))
    })
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L8: the blanket
/// `!spec.contains("forbid(unsafe_code)")` pin rejected an accurate
/// cross-reference to the crate attribute (`#![forbid(unsafe_code)]`,
/// `src/lib.rs:61`). Only the false claim is forbidden: a clause that ties
/// the attribute to the DACL read with a blocking or causal word -- i.e.
/// presents the unsafe ban as the technical block on the DACL read. A bare
/// cross-reference ("see `#![forbid(unsafe_code)]` in `src/lib.rs:61`")
/// names the attribute without claiming it blocks anything, so it passes,
/// even in the DACL paragraph itself -- and the probe pins the stronger
/// same-clause form (an accurate cross-reference in a clause that also
/// carries `dacl`), row 1280, F4.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F2: the triple the L8 revision used
/// -- the literal `forbid(unsafe_code)` AND `dacl` AND one of 11 blocking
/// words, all in one clause -- was simultaneously over- and
/// under-inclusive. It refused the truthful denial, which row 1279 owns
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F3), while admitting the same claim
/// reworded: "is why", "is the reason", "prohibits", "means ... not
/// possible", the crate's own "forbids `unsafe`" vocabulary, and bare
/// "ACL" for "DACL". The matcher below closes the under-inclusive half.
/// The ban arm now also matches the crate's own vocabulary -- `forbid`
/// plus `unsafe` in one clause, which subsumes the literal -- the object
/// arm also matches `acl` and `security descriptor`, not only `dacl`,
/// and the cue list gains the six capability-denial cues the review
/// names -- `prohibits`, `out of reach`, `requires`, `means`, `reason`,
/// `why` -- alongside the blocking words. Ten of the 11 are retained:
/// `because` is removed by row 1279 (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F3)
/// -- it existed only to catch denials and is redundant with the
/// impossibility verbs, and it refused the truthful denial ("the DACL
/// read is skipped, not because of forbid(unsafe_code)"), which now
/// passes while every paraphrase is still caught via the other cues
/// (see the probe's negative control). The "acl" needle is a substring:
/// it also matches "oracle"
/// (`docs/spec/store.md:103-104`, the F4 message/timing oracle). No shipped
/// clause trips on that -- the oracle clauses carry no ban in the same
/// clause and no ban in the next clause -- but a future oracle clause
/// that also names the ban and a cue would false-positive; that is a
/// known limit of the substring needle.
/// A verbatim paragraph pin was considered instead and rejected: the DACL
/// paragraph (`docs/spec/store.md:63-70`) carries the same "(it forbids
/// `unsafe` in its own code ...)" parenthetical row 1277 proved
/// rewordable, so a verbatim paragraph pin would refuse the probe's
/// passing cross-reference exactly as the whole-bullet pin would have;
/// and a verbatim pin catches nothing about a paraphrase inserted
/// elsewhere in the spec, which is this row's threat.
/// The two-clause split ("the DACL read is impossible; this is because
/// of forbid(unsafe_code)") IS caught, by a forward-only adjacent-pair
/// arm: a clause carrying the object plus a cue, immediately followed by
/// a clause carrying the ban. The general pair arm (ban plus object plus
/// cue anywhere across the pair) is deliberately NOT used: it refuses
/// the shipped spec, whose DACL paragraph is itself an object clause
/// followed by a ban-plus-cue clause (`store.md:64-66`), and it refuses
/// the probe's passing cross-reference for the same reason. The forward
/// order is proven clean on the shipped spec and on the cross-reference
/// mutation: no object-plus-cue clause is followed by a ban clause in
/// either.
/// Known limits, by design: a causal claim split across two clauses with
/// the ban FIRST ("this is because of forbid(unsafe_code); the DACL read
/// is impossible") is not caught -- the reverse pair order would refuse
/// the shipped spec (its DACL paragraph is itself a ban clause followed
/// by an object-plus-cue clause, `store.md:64-70`) and the literal-only
/// reverse would refuse the probe's passing cross-reference; a split with
/// a clause in between is not caught; and a claim that hides the object
/// behind a pronoun ("it is impossible because of forbid(unsafe_code)")
/// is not caught. (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F3: the positive pins
/// on "policy choice" and "not because it is technically impossible" are
/// a backstop ONLY against a rewrite that drops the accurate sentences --
/// they are presence pins, so they do nothing against an ADDED false claim
/// (every F1/F2 bypass keeps them intact). The negative pin above is the
/// only guard for added claims; its known limits are documented residuals.
/// The truthful denial no longer trips the pin: "because" left the cue
/// list, so "(the DACL read is skipped, not because of
/// forbid(unsafe_code))" passes, while every paraphrase is still caught
/// via the other cues. A one-clause accurate restatement that ties the ban
/// to the read with "prevents" and no dependency-relocation tail is still
/// refused -- the cue matcher cannot distinguish it from the false claim;
/// see the fix record, Sec. 11.)
fn spec_presents_the_unsafe_ban_as_a_dacl_block(spec: &str) -> bool {
    const OBJECT: [&str; 3] = ["dacl", "acl", "security descriptor"];
    const CUE: [&str; 16] = [
        "prevents",
        "blocks",
        "makes",
        "renders",
        "precludes",
        "rules out",
        "cannot",
        "can't",
        "unable",
        "impossible",
        "prohibits",
        "out of reach",
        "requires",
        "means",
        "reason",
        "why",
    ];
    let lower = spec.to_lowercase();
    let clauses = spec_clauses(&lower);
    let carries_ban = |clause: &str| {
        clause.contains("forbid(unsafe_code)")
            || (clause.contains("forbid") && clause.contains("unsafe"))
    };
    let carries_object = |clause: &str| OBJECT.iter().any(|word| clause.contains(word));
    let carries_cue = |clause: &str| CUE.iter().any(|word| clause.contains(word));
    clauses
        .iter()
        .any(|clause| carries_ban(clause) && carries_object(clause) && carries_cue(clause))
        || clauses
            .windows(2)
            .any(|pair| carries_object(&pair[0]) && carries_cue(&pair[0]) && carries_ban(&pair[1]))
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F5 (row 1287): the L9 scope pin,
/// clause-scoped. The shared-root residual sentence
/// (`docs/spec/store.md:70-71`) must name all five platforms in the
/// one clause that carries both "shared root" and "documented
/// residual". The bare `spec.contains` pins in
/// `assert_store_spec_acl_residual` cannot do this: "macOS" is also
/// satisfied by the blind-spots list and the macOS paragraph, and
/// "NFSv4" by the blind-spots list, so a revert of this sentence to
/// the pre-L9 "on Windows and on macOS" stayed green. The terms are
/// bare substrings, matching the neighbouring pins' idiom: "linux"
/// (not "linux mounts") so a legitimate reword such as "Linux
/// NFSv4/SMB mounts" still passes. Known limit, by design: `.any()`
/// over clauses -- a second shared-root-residual clause lacking a
/// term would still pass via the good one, exactly as the L8 helpers
/// accept any matching clause; and a clause naming "linux" without
/// "mounts" would pass, since the mount wording is not itself pinned.
fn spec_shared_root_residual_names_all_platforms(spec: &str) -> bool {
    const PLATFORM: [&str; 5] = ["windows", "macos", "linux", "nfsv4", "smb"];
    let lower = spec.to_lowercase();
    spec_clauses(&lower).iter().any(|clause| {
        clause.contains("shared root")
            && clause.contains("documented residual")
            && PLATFORM.iter().all(|platform| clause.contains(platform))
    })
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F6 (row 1282, option A): one
/// assertion naming the line to update. Fails when any probe anchor
/// no longer matches the live spec -- the spec was reworded or reflowed
/// -- and names each stale anchor's constant and the spec line it came
/// from, so the maintainer updates the constant in `tests/doc_gate.rs`
/// instead of debugging a "probe setup" failure. Called once at the top
/// of the probe, AFTER the baseline gate assert (a broken gate on the
/// shipped spec is the more important verdict and must report first).
/// The probe's per-case `assert_ne!` guards stay as backstops: if an
/// anchor is stale AND this check is ever bypassed, a `replacen`
/// no-op still fails loudly at "probe setup" rather than silently
/// passing a case.
fn assert_probe_anchors_current(spec: &str) {
    let anchors: [(&str, &str, &str); 6] = [
        (
            "PROBE_ANCHOR_RESIDUAL",
            PROBE_ANCHOR_RESIDUAL,
            "docs/spec/store.md:58",
        ),
        (
            "PROBE_ANCHOR_BLIND",
            PROBE_ANCHOR_BLIND,
            "docs/spec/store.md:53",
        ),
        (
            "PROBE_ANCHOR_0700",
            PROBE_ANCHOR_0700,
            "docs/spec/store.md:90",
        ),
        (
            "PROBE_ANCHOR_RECHECK",
            PROBE_ANCHOR_RECHECK,
            "docs/spec/store.md:26",
        ),
        (
            "PROBE_ANCHOR_PAREN",
            PROBE_ANCHOR_PAREN,
            "docs/spec/store.md:65",
        ),
        (
            "PROBE_ANCHOR_SHARED_ROOT_SCOPE",
            PROBE_ANCHOR_SHARED_ROOT_SCOPE,
            "docs/spec/store.md:71",
        ),
    ];
    let missing: Vec<String> = anchors
        .iter()
        .filter(|(_, anchor, _)| !spec.contains(*anchor))
        .map(|(name, anchor, line)| format!("{name} {anchor:?} (was {line})"))
        .collect();
    assert!(
        missing.is_empty(),
        "probe anchor(s) no longer match the live spec -- the spec was reworded or reflowed; update the named constant(s) in tests/doc_gate.rs to the new wording (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F6): {}",
        missing.join(", ")
    );
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L8: probe -- the gate must catch the false
/// "closes the window on Unix" claim reworded, and the unsafe-ban-as-block
/// claim reworded, while passing an accurate cross-reference to
/// `#![forbid(unsafe_code)]` (`src/lib.rs:61`). Each mutated copy runs the
/// exact gate logic (`assert_store_spec_acl_residual`) under
/// `catch_unwind`, and the probe asserts on the panic message, so a
/// failure lands at the intended assertion, not at some other pin. Every
/// rewording keeps the corrected wording ("root's mode-bit refusal",
/// "check-then-rename", "temp_file_still_ours", "policy choice",
/// "not because it is technically impossible") intact.
/// The closure wordings are inserted inside the corrected sentence, so
/// they also break the verbatim pin -- but the closure pin is asserted
/// first, so the observed failure is still the closure pin.
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1: the closure wordings also
/// cover the bare "closes on Unix" adjacency, a line-wrapped insertion,
/// and OS-named claims -- "macOS", "Darwin", and "closed on Unix".)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F2: the unsafe-ban wordings are
/// appended at the end of the spec -- the parenthetical anchor sits in a
/// clause that already carries "because" and "impossible", so it cannot
/// isolate a paraphrase's own cue -- and the loop covers the six
/// paraphrases, the original wording, and the two-clause split.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F3: the probe also carries four
/// negative controls -- accurate prose the old pins refused, appended
/// at the end of the spec: the ACL-example sentence with "closes on
/// Linux", "the Windows ..." (the old "the window" substring), "installs
/// are unaffected" (the old "all" substring), and the truthful denial.
/// The first and fourth failed pre-fix; the second and third passed
/// pre-fix already and are pinned against a future regression.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F4: rows (a)-(c) of the review
/// were already covered -- the bare "closes on Unix" adjacency, the
/// wrapped insertions, and the macOS/Darwin wordings are all in the
/// loop above -- so this row adds only the two genuine gaps: (d) the
/// all-capitals closure wording, appended so the lowercasing is proven
/// on the wording's own text, and (e) an accurate cross-reference in
/// the SAME clause as "dacl", as a fifth negative control -- the
/// probe's old cross-reference passed trivially because its clause
/// carries no dacl. The "prevents" residual is a separate row, 1295,
/// and is not fixed here.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F5: the L9 scope pin's three
/// cases -- the full revert to the pre-L9 "on Windows and on macOS",
/// the "(NFSv4/SMB)" drop, and the Linux-mounts drop -- each reverts
/// only the shared-root scope phrase, so the only assertion that can
/// fail is the new clause-scoped pin.)
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: three cases for the narrowed
/// residual -- the old "closes" claim reintroduced, the check-then-rename
/// race wording dropped, and the identity-check naming dropped -- each
/// mutates only the narrowed wording, so the only assertion that can fail
/// is the intended new pin.)
#[test]
fn store_spec_acl_residual_probe_catches_reworded_claims() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    // Baseline: the shipped spec passes the gate.
    assert_store_spec_acl_residual(&spec);
    // CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F6: the probe's mutation anchors
    // must still match the live spec -- a reword or reflow that moves or
    // splits one fails here, naming the constant to update, instead of
    // failing later at a "probe setup" `assert_ne!`.
    assert_probe_anchors_current(&spec);

    // The Unix-closure claim, reworded -- each must fail the gate at the
    // closure pin.
    for wording in [
        "That closes the window on Unix",
        "Closes the window on Unix",
        "The re-check closes on every Unix",
        "The re-check closes the window on every Unix",
        // CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1: the three gaps the
        // review names -- bare adjacency, line-wrapped insertion,
        // OS-named closure claim -- plus the row's four wrapped
        // variants (V1 is the exact historical claim split over a
        // line break; V4 uses "closed", not "closes").
        "The re-check closes on Unix",
        "The re-check closes\non Unix stays open there",
        "Closes the Unix window",
        "The re-check closes the window on macOS",
        "The window is closed on Unix by the re-check",
        "Closes the window\non Unix",
        "The window is closed on Darwin by the re-check",
    ] {
        let mutated = spec.replacen(
            PROBE_ANCHOR_RESIDUAL,
            &format!("{PROBE_ANCHOR_RESIDUAL}. {wording}"),
            1,
        );
        assert_ne!(
            mutated, spec,
            "probe setup: the '{wording}' rewording must change the spec"
        );
        let message = gate_failure_message(&mutated).unwrap_or_else(|| {
            panic!("gate must fail on the reworded Unix-closure claim '{wording}'")
        });
        assert!(
            message.contains("must not keep the false 'closes on Unix' claim"),
            "gate must fail at the closure pin on '{wording}', got: {message}"
        );
    }

    // CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F1: the same wrapped claim,
    // appended at the end of the spec, far from the corrected sentence's
    // "closes" -- this isolates the clause-join half of the fix: with
    // the old '\n' split the claim is two clauses and neither half
    // carries "closes" and "unix" together, so only the join catches it.
    // (The anchor insertions above sit next to the corrected sentence's
    // own "closes", so the helper arms alone catch them even without
    // the join; this case proves the join itself.)
    let mutated = format!("{spec}\nThe re-check closes\non Unix stays open there.\n");
    assert_ne!(
        mutated, spec,
        "probe setup: the appended wrapped claim must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .unwrap_or_else(|| panic!("gate must fail on the appended wrapped claim"));
    assert!(
        message.contains("must not keep the false 'closes on Unix' claim"),
        "gate must fail at the closure pin on the appended wrapped claim, got: {message}"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F4: the same closure claim in
    // all capitals, appended at the end of the spec -- this isolates
    // the lowercasing half of the fix: the helpers lowercase the spec
    // before matching ("in any capitalisation", closure helper doc),
    // but no probe case exercised it -- the loop's closest case,
    // "Closes the window on Unix", is sentence-case only. The append
    // (not the anchor loop) is deliberate: an anchor insertion would
    // sit in a clause that also carries the corrected sentence's
    // "post-creation swap", and the wording's own "re-check closes"
    // would trip the recheck pin too (scratch D-UPPER-ANCHOR) -- the
    // append proves the closure pin catches the wording on its own
    // text, far from the corrected sentence's "closes".
    let mutated = format!("{spec}\nTHE RE-CHECK CLOSES THE WINDOW ON UNIX\n");
    assert_ne!(
        mutated, spec,
        "probe setup: the uppercase closure claim must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .unwrap_or_else(|| panic!("gate must fail on the uppercase Unix-closure claim"));
    assert!(
        message.contains("must not keep the false 'closes on Unix' claim"),
        "gate must fail at the closure pin on the uppercase claim, got: {message}"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2: the re-check-post-creation
    // claim, reworded -- each must fail the gate at the new negative
    // pin. The corrected narrowed wording stays intact, so the only
    // assertion that can fail is the intended one.
    for wording in [
        "The re-check closes the post-creation swap",
        "The CLI's re-check closes the post-creation temp-name swap",
        "The post-creation temp-name swap the CLI's re-check closes on Linux",
    ] {
        let mutated = spec.replacen(
            PROBE_ANCHOR_RESIDUAL,
            &format!("{PROBE_ANCHOR_RESIDUAL}. {wording}"),
            1,
        );
        assert_ne!(
            mutated, spec,
            "probe setup: the '{wording}' rewording must change the spec"
        );
        let message = gate_failure_message(&mutated)
            .expect("gate must fail on the reworded re-check-post-creation claim");
        assert!(
            message.contains("must not claim the re-check closes the post-creation swap"),
            "gate must fail at the re-check-post-creation pin on '{wording}', got: {message}"
        );
    }

    // The unsafe-ban-as-block claim, reworded -- each must fail at the
    // forbid pin. (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F2: the reviewer's six
    // paraphrases -- "why" / "reason" / "prohibits" / "means ... not
    // possible" / the crate's own "forbids `unsafe`" vocabulary / bare
    // "ACL" -- plus the original "(forbid(unsafe_code) makes a DACL read
    // impossible)" wording, plus the two-clause split. Each wording is
    // APPENDED at the end of the spec, not inserted at the parenthetical:
    // the parenthetical sits in a clause that already carries "because"
    // and "impossible" from the shipped "not because it is technically
    // impossible", so an insertion there trips the pre-fix helper on the
    // shipped words and never isolates the paraphrase's own cue. The
    // append keeps every other pin intact, so the only assertion that
    // can fail is the intended one.)
    for wording in [
        "(forbid(unsafe_code) is why the DACL read is skipped)",
        "(forbid(unsafe_code) is the reason no DACL check exists)",
        "(a DACL read needs unsafe, which forbid(unsafe_code) prohibits)",
        "(forbid(unsafe_code) means a DACL read is not possible)",
        "(the crate forbids `unsafe`, so a DACL read is out of reach)",
        "(forbid(unsafe_code) prevents reading the Windows ACL)",
        "(forbid(unsafe_code) makes a DACL read impossible)",
        "The DACL read is impossible; this is because of forbid(unsafe_code).",
    ] {
        let mutated = format!("{spec}\n{wording}\n");
        assert_ne!(
            mutated, spec,
            "probe setup: the '{wording}' rewording must change the spec"
        );
        let message = gate_failure_message(&mutated).unwrap_or_else(|| {
            panic!("gate must fail on the reworded unsafe-ban claim '{wording}'")
        });
        assert!(
            message.contains("must not present the unsafe ban as a technical block"),
            "gate must fail at the unsafe-ban pin on '{wording}', got: {message}"
        );
    }

    // CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F3: accurate prose the old pins
    // refused -- each must PASS the gate. Every sentence is APPENDED at
    // the end of the spec, so every other pin stays intact and the only
    // assertion that can fail is the intended one passing. Pre-fix, the
    // first and fourth failed: the ACL-example sentence at the closure
    // pin ("closes" + "unix" in one clause, the SCOPE substrings being
    // long gone) and the truthful denial at the unsafe-ban pin (the
    // "because" cue). The second and third passed pre-fix already --
    // the SCOPE list that refused them ("everyone" containing "every",
    // "installs" containing "all") was removed by row 1277 -- and are
    // pinned here so no future pin reintroduces them.
    // (CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F4: a fifth control -- the
    // accurate cross-reference in the SAME clause as "dacl". The
    // probe's old cross-reference case passes trivially because its
    // clause carries no dacl; this one carries the ban and the object
    // in one clause with no cue, so it passes only because the pin
    // needs all three. The armed twin -- the same clause with
    // "impossible" -- is caught; see the scratch run.)
    for wording in [
        "The re-check closes on Linux, but on Unix a chmod +a \"everyone allow write\" grant leaves 0755 and is still accepted",
        "On Unix the Windows ACL model is invisible too",
        "On Unix installs are unaffected",
        "(the DACL read is skipped, not because of forbid(unsafe_code))",
        "The DACL read is declined (see `#![forbid(unsafe_code)]` in `src/lib.rs:61`) as a policy choice",
    ] {
        let mutated = format!("{spec}\n{wording}\n");
        assert_ne!(
            mutated, spec,
            "probe setup: the '{wording}' accurate wording must change the spec"
        );
        let message = gate_failure_message(&mutated);
        assert!(
            message.is_none(),
            "gate must pass on the accurate wording '{wording}', but failed with: {}",
            message.unwrap_or_default()
        );
    }

    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F3: the pre-L7 misattribution,
    // restored verbatim -- must fail the gate at the new negative pin.
    // The L7 wording stays intact, so the only assertion that can fail
    // is the intended one.
    let mutated = spec.replacen(
        PROBE_ANCHOR_BLIND,
        "but on macOS it is blind to ACLs (the test is `cfg(unix)`), so an",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: the cfg(unix) restoration must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail on the restored cfg(unix) attribution");
    assert!(
        message.contains("must not keep the pre-L7 misattribution"),
        "gate must fail at the cfg(unix) pin on the restored attribution, got: {message}"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F3: the L7 wording dropped --
    // must fail the gate at the new positive pin. Every other pin
    // still holds on the reworded sentence, so the only assertion that
    // can fail is the intended one.
    let mutated = spec.replacen(
        PROBE_ANCHOR_BLIND,
        "but on macOS it cannot see them, so an",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: dropping 'blind to ACLs' must change the spec"
    );
    let message =
        gate_failure_message(&mutated).expect("gate must fail when 'blind to ACLs' is dropped");
    assert!(
        message.contains("must state that the mode-bit test is blind to ACLs"),
        "gate must fail at the blind-to-ACLs pin on the dropped wording, got: {message}"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5: the create-path sentence,
    // reworded -- must fail the gate at the new create-path pin. The
    // rest of the spec stays intact, so the only assertion that can
    // fail is the intended one.
    let mutated = spec.replacen(PROBE_ANCHOR_0700, "The `0700` is the whole story", 1);
    assert_ne!(
        mutated, spec,
        "probe setup: the create-path rewording must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the create-path sentence is reworded");
    assert!(
        message.contains("must state that the 0700 creation mode is the mode bits only"),
        "gate must fail at the create-path pin on the reworded sentence, got: {message}"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6: the store re-check sentence,
    // reworded -- must fail the gate at the new re-check pin. The rest
    // of the spec stays intact, so the only assertion that can fail is
    // the intended one.
    let mutated = spec.replacen(
        PROBE_ANCHOR_RECHECK,
        "Every write checks the root once at the start",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: the re-check rewording must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the re-check sentence is reworded");
    assert!(
        message.contains(
            "must state that every write re-checks the root after the scratch file is created"
        ),
        "gate must fail at the re-check pin on the reworded sentence, got: {message}"
    );

    // An accurate cross-reference to the crate attribute -- must pass.
    let mutated = spec.replacen(
        PROBE_ANCHOR_PAREN,
        "(see `#![forbid(unsafe_code)]` in `src/lib.rs:61`)",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: the cross-reference must change the spec"
    );
    assert_store_spec_acl_residual(&mutated);

    // CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F1 (row 1284): the new pins'
    // own probe cases. Each mutates only the corrected wording, so the
    // only assertion that can fail is the intended new pin.
    // (a) The bounded-scope wording, reworded -- must fail at the new
    // verbatim pin.
    let mutated = spec.replacen(
        "only the bytes `get` returns",
        "bounds every byte in the store",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: the bounded-scope rewording must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the bounded-scope wording is reworded");
    assert!(
        message.contains("must state the corrected bounded-scope wording verbatim"),
        "gate must fail at the bounded-scope pin on the reworded sentence, got: {message}"
    );

    // (b) The first-writer-wins wording, dropped -- must fail at the new
    // verbatim pin.
    let mutated = spec.replacen(
        "first-writer-wins, not root-trust-independent",
        "first-writer-wins",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: dropping the first-writer-wins scoping must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the first-writer-wins scoping is dropped");
    assert!(
        message.contains("must state the corrected first-writer-wins wording verbatim"),
        "gate must fail at the first-writer-wins pin on the dropped wording, got: {message}"
    );

    // (c) The old unscoped sentence, restored verbatim -- must fail at
    // the new negative pin.
    let mutated = format!(
        "{spec}\nA shared root is bounded because a substituted object fails the content-hash check.\n"
    );
    assert_ne!(
        mutated, spec,
        "probe setup: the restored old bounded sentence must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail on the restored old bounded sentence");
    assert!(
        message.contains("must not keep the unscoped 'bounded because"),
        "gate must fail at the unscoped-bounded pin on the restored sentence, got: {message}"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F5 (row 1287): the L9 scope
    // pin's own probe cases. Each mutates only the shared-root scope
    // phrase, so the only assertion that can fail is the intended new
    // pin -- the bare "NFSv4" pin still passes via the blind-spots
    // list (`docs/spec/store.md:53`), and "macOS" via the macOS
    // paragraph, on every mutation below.
    // (d) The L9 scope, reverted to the exact pre-L9 wording
    // (`git show f3565ba~1:docs/spec/store.md`) -- must fail at the
    // new clause-scoped pin. Pre-fix this stayed green (see the
    // scratch probe `p-pre.raw.log`: 24/24 gate asserts pass on the
    // reverted spec).
    let mutated = spec.replacen(PROBE_ANCHOR_SHARED_ROOT_SCOPE, "on Windows and on macOS", 1);
    assert_ne!(
        mutated, spec,
        "probe setup: the L9 scope revert must change the spec"
    );
    let message =
        gate_failure_message(&mutated).expect("gate must fail when the L9 scope is reverted");
    assert!(
        message.contains(
            "must name Windows, macOS, Linux mounts, NFSv4, and SMB in the shared-root residual clause"
        ),
        "gate must fail at the shared-root scope pin on the reverted sentence, got: {message}"
    );

    // (e) Only "(NFSv4/SMB)" dropped -- must fail at the new pin.
    // This isolates the NFSv4/SMB terms: the bare "NFSv4" pin still
    // passes, so only the clause-scoped pin can catch it.
    let mutated = spec.replacen(
        PROBE_ANCHOR_SHARED_ROOT_SCOPE,
        "on Windows, macOS, and Linux mounts with non-POSIX ACLs",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: dropping '(NFSv4/SMB)' must change the spec"
    );
    let message =
        gate_failure_message(&mutated).expect("gate must fail when '(NFSv4/SMB)' is dropped");
    assert!(
        message.contains(
            "must name Windows, macOS, Linux mounts, NFSv4, and SMB in the shared-root residual clause"
        ),
        "gate must fail at the shared-root scope pin on the dropped '(NFSv4/SMB)', got: {message}"
    );

    // (f) Only "Linux mounts with non-POSIX ACLs" dropped -- must
    // fail at the new pin. This isolates the "linux" term: the
    // sentence still names Windows, macOS, NFSv4, and SMB.
    let mutated = spec.replacen(
        PROBE_ANCHOR_SHARED_ROOT_SCOPE,
        "on Windows, macOS, and NFSv4/SMB mounts",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: dropping the Linux mounts phrase must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the Linux mounts phrase is dropped");
    assert!(
        message.contains(
            "must name Windows, macOS, Linux mounts, NFSv4, and SMB in the shared-root residual clause"
        ),
        "gate must fail at the shared-root scope pin on the dropped Linux mounts phrase, got: {message}"
    );

    // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1 (row 1294): the narrowed
    // residual's own probe cases. Each mutates only the narrowed
    // wording, so the only assertion that can fail is the intended new
    // pin -- every other pin still holds on the mutated spec.
    // (g) The old "what closes" claim, reintroduced -- the root's
    // mode-bit refusal credited alone with closing the post-creation
    // swap on Linux. The narrowed mechanism needles stay intact, and
    // the closure helper (which needs a closure platform after
    // "closes", and finds "linux") and the re-check pin both pass, so
    // the failure lands at the verbatim pin.
    let mutated = spec.replacen(
        "is a layer, not the sole block",
        "is what closes the post-creation swap on Linux",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: reintroducing the old 'what closes' claim must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the old 'what closes' claim is reintroduced");
    assert!(
        message.contains("must state the corrected post-creation residual sentence verbatim"),
        "gate must fail at the verbatim pin on the reintroduced 'what closes' claim, got: {message}"
    );

    // (h) The check-then-rename race wording, dropped -- must fail at
    // the new check-then-rename pin. This isolates the race needle:
    // the identity-check naming stays intact, so only the race pin
    // can catch it.
    let mutated = spec.replacen(
        "the Unix residual is only the check-then-rename race",
        "the Unix residual is the whole write window",
        1,
    );
    assert_ne!(
        mutated, spec,
        "probe setup: dropping the check-then-rename race wording must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the check-then-rename race wording is dropped");
    assert!(
        message.contains("must state that the Unix residual is the check-then-rename race"),
        "gate must fail at the check-then-rename pin on the dropped race wording, got: {message}"
    );

    // (i) The identity-check naming, dropped -- must fail at the new
    // identity-check pin. This isolates the naming needle: the race
    // wording stays intact, so only the naming pin can catch it.
    let mutated = spec.replacen("temp_file_still_ours", "the identity check", 1);
    assert_ne!(
        mutated, spec,
        "probe setup: dropping the identity-check naming must change the spec"
    );
    let message = gate_failure_message(&mutated)
        .expect("gate must fail when the identity-check naming is dropped");
    assert!(
        message.contains("must name the pre-rename identity check"),
        "gate must fail at the identity-check pin on the dropped naming, got: {message}"
    );
}

/// Runs the ACL-residual gate logic and returns its panic message when it
/// fails, `None` when it passes. (L8 probe helper.)
///
/// The gate's pin panics are caught by `catch_unwind` -- on a green run
/// the probe catches one panic per failing gate call, and the default
/// panic hook prints a `thread '...' panicked` trace for each one
/// before the unwind reaches `catch_unwind`. To keep a green run quiet,
/// this helper installs a no-op hook for the duration of the
/// `catch_unwind` call only (`take_hook` / `set_hook` / restore) and
/// restores the previous hook before returning, so a panic anywhere
/// else -- the probe's own assertions, the gate itself, any later test
/// -- still prints loudly. (Row 1281,
/// CAND-R2-INF-CLI03-R3-F3-R1-L8-R1-F5.)
///
/// Unwind requirement: `catch_unwind` can only catch a panic if the
/// test binary unwinds on panic. No profile sets `panic = "abort"`
/// today -- the crate `Cargo.toml` has no `[profile.*]` section and
/// there is no `.cargo/config.toml` -- but a future
/// `[profile.test]` / `[profile.release]` with `panic = "abort"` would
/// abort the test binary inside this helper instead of failing the
/// probe at the intended assertion. Do not add such a profile without
/// reworking this helper first.
///
/// Known limit: the panic hook is process-global, so the no-op window
/// is one `catch_unwind` call at a time and tiny, but a concurrent
/// test's panic trace landing exactly inside that window would be
/// swallowed (its failure would still be reported by the harness).
/// On a green run no other test panics, so nothing is swallowed in
/// practice.
fn gate_failure_message(spec: &str) -> Option<String> {
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let outcome = std::panic::catch_unwind(|| assert_store_spec_acl_residual(spec));
    std::panic::set_hook(previous_hook);
    match outcome {
        Ok(()) => None,
        Err(payload) => {
            if let Some(message) = payload.downcast_ref::<&str>() {
                Some((*message).to_string())
            } else if let Some(message) = payload.downcast_ref::<String>() {
                Some(message.clone())
            } else {
                Some("<non-string panic payload>".to_string())
            }
        }
    }
}

/// CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F3: the marathon macOS arm's comment
/// carries the L7 distinction a third time -- "(the mode-bit test is blind
/// to ACLs)" -- and the L7 commit reworded it there from "(the test is
/// `cfg(unix)`)". The arm's behaviour (accepting the ACL-broadened root)
/// is pinned by the arm itself, but the comment's explanation of WHY was
/// unpinned: restoring the `cfg(unix)` parenthetical stayed green. This
/// gate pins the comment wording, so all three places (spec, CLI comment,
/// marathon comment) agree and a revert in any one fails a gate. The
/// pre-L7 fragment below is the verbatim pre-L7 comment
/// (`git show 3b5dfa5~1:tests/marathon_store_tests.rs`); it must fail
/// both needles, which is the negative control for this test.
/// (Decision, row 1274 scope item 4: GATE, not delete -- the parenthetical
/// is the rationale a future maintainer needs to understand why the arm
/// accepts a broadened root; deleting it would leave the arm looking like
/// it accepts a security hole for no reason.)
#[test]
fn marathon_macos_arm_comment_states_the_acl_blindness() {
    let marathon = fs::read_to_string(repo_path("tests/marathon_store_tests.rs"))
        .expect("marathon store tests exist");
    assert!(
        marathon.contains("(the mode-bit test is blind to ACLs)"),
        "marathon macOS-arm comment must state the mode-bit test is blind to ACLs"
    );
    assert!(
        !marathon.contains("(the test is `cfg(unix)`"),
        "marathon macOS-arm comment must not keep the pre-L7 'test is cfg(unix)' misattribution"
    );
    // Negative control: the verbatim pre-L7 comment fails both needles.
    let pre_l7 = "// (the test is `cfg(unix)`). This arm pins that boundary the";
    assert!(
        !pre_l7.contains("(the mode-bit test is blind to ACLs)"),
        "probe setup: the pre-L7 marathon comment must lack the blindness wording"
    );
    assert!(
        pre_l7.contains("(the test is `cfg(unix)`)"),
        "probe setup: the pre-L7 marathon comment must carry the cfg(unix) attribution"
    );
}

/// CAND-R2-INF-CLI03-R3-F4: the store spec still claimed the INF-L09
/// oracle was not closed -- `get` reports "object not found" and "object
/// does not match its key" distinctly -- while the code collapses every
/// `get` fault to the one message "object is absent or unreadable"
/// (`src/store.rs`, `store_read_fault` and the validate/hash-mismatch
/// paths), the F1 sentence in the same spec already says `get` reports
/// a substituted object as absent or unreadable, and COMPATIBILITY.md,
/// the release runbook, and doc_gate already pin that message. This gate
/// pins the corrected spec wording, so a future maintainer cannot "fix"
/// the code to match the spec and reopen the store-name existence /
/// wrong-key oracle.
#[test]
fn store_spec_states_the_single_message_get_contract() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    assert!(
        spec.contains("object is absent or unreadable"),
        "store spec must state that get reports every failure as \"object is absent or unreadable\""
    );
    assert!(
        !spec.contains("does not match its key"),
        "store spec must not keep the stale claim that get reports a wrong-key object distinctly"
    );
    // CAND-R2-INF-CLI03-R3-F4-R1-A1: the one-message contract closes the
    // message oracle only. The spec must scope the claim to messages and
    // record the measured timing residual (absent vs present names are
    // distinguishable by wall-clock time; no minimal store-side close
    // exists), not claim a lookup is not an existence oracle at all.
    assert!(
        spec.contains("It is still a timing oracle (CAND-R2-INF-CLI03-R3-F4-R1-A1)"),
        "store spec must record the measured timing residual for absent vs present names"
    );
    assert!(
        !spec.contains("so a lookup is not an existence oracle"),
        "store spec must not claim a lookup is not an existence oracle without scoping it to messages"
    );
}

/// CAND-R2-INF-CLI03-R3-F4-R1-A3: the metadata-to-open swap check in
/// `read_bounded` is Unix-only. The spec must say so, and must state the
/// bound: a swapped file fails the content-hash check, so the worst case is
/// a failed `get`, never a wrong one. The pins are exact single-line
/// phrases, nothing broader: a wider pin would reject accurate prose, the
/// failure mode the L8 lexical pins showed. No negative pin is added: no
/// stale sentence claims the check works off Unix -- the code comments
/// already scope it to Unix, and the spec was silent, not false. The code
/// comment itself is pinned too, so a future edit that drops the Unix
/// qualifier from `read_bounded` fails here instead of silently widening
/// the claim.
#[test]
fn store_spec_states_the_swap_check_is_unix_only() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    assert!(
        spec.contains("The metadata-to-open swap check in `read_bounded` is Unix-only"),
        "store spec must state that the swap check is Unix-only"
    );
    assert!(
        spec.contains("The worst case is a failed `get`, never a wrong `get`"),
        "store spec must state the bound on a swapped file"
    );
    assert!(
        spec.contains("(CAND-R2-INF-CLI03-R3-F4-R1-A3)"),
        "store spec must cite the finding that pins the Unix-only swap check"
    );
    let store = fs::read_to_string(repo_path("src/store.rs")).expect("store source");
    assert!(
        store.contains("On Unix the device/inode pair also catches"),
        "the read_bounded comment must scope the swap check to Unix"
    );
}

/// CAND-R2-INF-CLI03-R3-F4-R1-A2: the store spec and the `contains` rustdoc
/// must state that `contains` is a name-presence snapshot, not a validity
/// check: a planted file that is not a valid image still answers `true`,
/// and only `get` proves the bytes. The pins are exact single-line phrases,
/// nothing broader: a wider pin would reject accurate prose, the failure mode
/// the L8 lexical pins showed. No negative pin is added: no stale
/// contains-validity sentence exists in the spec or the rustdoc to forbid --
/// the rustdoc's first line is ambiguous, not false, and is clarified rather
/// than removed -- and the marathon test is the behavioural guard: if a
/// future maintainer "fixes" `contains` to validate, it fails.
#[test]
fn store_spec_states_contains_is_a_name_presence_snapshot() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    assert!(
        spec.contains("including planted bytes that are not a valid image"),
        "store spec must state that a planted non-image still answers contains true"
    );
    assert!(
        spec.contains("(CAND-R2-INF-CLI03-R3-F4-R1-A2)"),
        "store spec must cite the finding that pins the contains snapshot semantics"
    );
    let store = fs::read_to_string(repo_path("src/store.rs")).expect("store source");
    assert!(
        store.contains("not read or validate the bytes"),
        "the contains rustdoc must state that it does not read or validate the bytes"
    );
}

/// CAND-R2-INF-CLI03-R3-F4-R1-A4: `get` reads under this handle's ceiling,
/// not under the default codec ceiling. The spec must say so: a handle opened
/// with `open_with_limits` / `with_limits` enforces its own
/// `Limits::max_total_bytes` (8 MiB for `Limits::strict()`), and the default
/// 1 GiB is only the ceiling a default handle carries. The envelope bound is
/// the same ceiling plus the fixed 4096-byte envelope overhead, not the same
/// bound. The pins are exact single-line phrases, nothing broader: a wider
/// pin would reject accurate prose, the failure mode the L8 lexical pins
/// showed. The negative pin forbids the stale phrase: the sentence it came
/// from was false for a non-default handle, not merely silent. The code
/// comment itself is pinned too, so a future edit that drops the
/// handle qualifier from `get` fails here instead of silently widening the
/// claim.
#[test]
fn store_spec_states_get_reads_under_this_handles_ceiling() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    assert!(
        spec.contains("`get` reads under this handle's ceiling"),
        "store spec must state that get reads under this handle's ceiling"
    );
    assert!(
        spec.contains("signature envelope gets the ceiling plus the fixed 4096-byte overhead"),
        "store spec must state that the envelope bound is the ceiling plus the fixed overhead"
    );
    assert!(
        spec.contains("(CAND-R2-INF-CLI03-R3-F4-R1-A4)"),
        "store spec must cite the finding that pins the handle-ceiling wording"
    );
    assert!(
        !spec.contains("default codec ceiling"),
        "store spec must not keep the stale claim that get reads under the default codec ceiling"
    );
    let store = fs::read_to_string(repo_path("src/store.rs")).expect("store source");
    assert!(
        store.contains("The bytes are read under this handle's size ceiling"),
        "the get rustdoc must state that the read is under this handle's size ceiling"
    );
}

/// CAND-R2-INF-CLI03-R3-F1-R1-L5 (row 1266): the `store get` write path
/// carries a deny-only test seam (`ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT`)
/// that the H2.33 audit could not see (it scanned only root `src/`), and
/// `docs/spec/store.md` did not mention it at all. This gate pins the
/// seam paragraph in the store spec: the variable name, the deny-only
/// character, the every-build (including release) consultation, the
/// legitimate `None` from non-store commands, and the documented
/// exception to H2.33. The audit half lives in
/// `tests/redteam_battery.rs` (`h2_33_cfg_audit`, extended in the same
/// row) and its CLI mirror in `cli/active-infinity-cli/tests/cli_tests.rs`
/// (`cli_sources_pass_the_h2_33_audit`).
#[test]
fn store_spec_documents_the_store_root_test_seam() {
    let spec = fs::read_to_string(repo_path("docs/spec/store.md")).expect("store spec exists");
    assert!(
        spec.contains("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT"),
        "store spec must name the store-root test seam variable"
    );
    assert!(
        spec.contains("deny-only test seam"),
        "store spec must call the seam deny-only"
    );
    assert!(
        spec.contains("consulted in every build"),
        "store spec must state that the seam is consulted in every build, including release builds"
    );
    assert!(
        spec.contains("commands pass `None` legitimately"),
        "store spec must state that non-store commands pass None legitimately"
    );
    assert!(
        spec.contains("documented exception to H2.33"),
        "store spec must mark the seam as a documented exception to H2.33"
    );
}

/// R2-INF-ENC-01 rework 2 (F3/F4): `docs/spec/layout.md` states the blob-table
/// rule the encoder implements (rework 2, option A -- the 206545b rule):
/// records are identified by their full `(hash, offset, length)` tuple and
/// are NOT unique by `(hash, emitted length)`; a payload-less entry is keyed
/// by its declared `size`; each payload-less entry's representative is the
/// first payload-less `Blob` node for that declared size in canonical node
/// order; adjacent byte-identical emitted records merge, the survivor being
/// the first record of the run in emission order; and section 6 step 4 keys
/// blobs by `(hash, size, payload presence)`. The rework-1 pins (unique by
/// `(hash, emitted length)`, unique per hash regardless of declared size,
/// "representative node's declared size", "deduplicates by hash alone")
/// described the rework-1 collapse and are false under option A, where the
/// three-entry image is canonical again.
#[test]
fn layout_spec_states_the_blob_table_key_rule() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    assert!(
        spec.contains("Records are NOT unique by"),
        "layout spec section 4.3 must state that blob table records are NOT unique by (hash, emitted length)"
    );
    assert!(
        spec.contains("a payload-less entry (length 0) is keyed by its"),
        "layout spec section 4.3 must state that a payload-less entry is keyed by its declared size"
    );
    assert!(
        spec.contains("representative is the first payload-less"),
        "layout spec section 4.3 must define the representative of a payload-less entry"
    );
    assert!(
        spec.contains("for that declared size in canonical node order"),
        "layout spec section 4.3 must define the representative in canonical node order"
    );
    assert!(
        spec.contains("the first record of the run in emission order"),
        "layout spec section 4.3 must define the merge survivor"
    );
    assert!(
        spec.contains("keep the canonical first-occurrence order"),
        "layout spec section 4.3 must state the tie rule for equal sort sizes"
    );
    assert!(
        spec.contains("keyed by `(hash, size, payload presence)`"),
        "layout spec section 6 step 4 must state that blob entries are keyed by (hash, size, payload presence)"
    );
}

/// CAND-R2-INF-DEC-03-R3-F1-R1-L3: the decoded-bytes budget docs must name
/// every struct/tuple slot the pre-pass charges, not just the `Annotation`
/// and `ProvEntry` structs (review of the 1027 fix, finding F3; re-found
/// by the 1028 review as F5). The 1027 fix added the extension-tuple
/// charge, the 1028 fix the field tuples, CHILDREN the array-child
/// `NodeId`s, PARTS the `InterpPart`s, F2-R1-F1 the type-enum member
/// `String` slots, and F3 the two binding tuples -- but the `Limits`
/// field doc, spec section 11, the `decoded_payload_bytes` divergence doc,
/// and the `check_decoded_budget` doc still enumerated only
/// `Annotation`/`ProvEntry`, and the pre-pass doc still claimed "every
/// byte ... is charged" while the `String` slot of each constraint enum
/// item was uncharged (CAND-R2-INF-DEC-03-R3-F1-R1-F1) until row 1234
/// charged it. The pins
/// below fail if any location drops the corrected enumeration or reverts
/// to the unqualified claim; the phrases are pinned exactly, not
/// paraphrased, and flattened so the pin is on the words, not the line
/// breaks (rustdoc `///` / `//!` markers are stripped first).
/// CAND-R2-INF-DEC-03-R3-F3-R1-L3 reworded the binding entry: the
/// 64-bit literal "56 bytes per binding" is false on 32-bit, so the pin
/// is on the architecture-neutral enumeration instead.
/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4 (row 1324): the public
/// `Limits::max_decoded_bytes` field doc was decode-only -- it never stated
/// that `encode_with_limits`/`encode` refuse on the same ceiling. The field
/// doc now carries the section-11 sentence; the pin below asserts its two
/// key phrases on the field-doc slice only (not the whole file), so the gate
/// fails if the sentence leaves the field doc.
#[test]
fn decoded_budget_docs_enumerate_every_charged_slot() {
    let phrases = CHARGED_SLOT_PHRASES;
    // Spec section 11 (docs/spec/layout.md): slice to section 11 first,
    // so the pin fails if a phrase leaves section 11 even when the words
    // survive elsewhere in the file (row 1329: the whole-file pin stayed
    // green with a phrase parked in section 12).
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_charged_slot_phrases(&flat);
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F3 (LOW, row
    // 1405): the contains loop above is placement-free -- restating the
    // enumeration as a comment or fenced example elsewhere in section 11
    // kept it green. Pin the contiguous enumeration paragraph as one
    // fragment (spec order), exactly once, on the section-11 flat only.
    assert_charged_slot_enumeration(&flat);
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F3-R1-F1 (row 1341,
    // round 2 rework of review round 1 finding 1, MEDIUM): the "unaffected"
    // sentence claimed default `validate()` and the `view` path are
    // unaffected by `max_decoded_bytes`, but default `validate()` runs the
    // canonical proof, whose decode leg is bounded by `max_decoded_bytes`
    // (validate.rs:164-171, decode.rs:93-94; bomb test
    // decode_budget_tests.rs:118). The qualified wording below is pinned
    // in spec section 11 (the field-doc slice pins the same words below);
    // the pin is on the words, not the line breaks.
    assert!(
        flat.contains("`validate_with(verify_canonical:false)` (no materialisation) and the zero-copy view accessors are unaffected; default `validate()` and `InfinityView::new` run the canonical proof, whose decode leg is bounded by `max_decoded_bytes`."),
        "layout spec section 11 must qualify the validate/view unaffected claim: validate_with(verify_canonical:false) and the zero-copy view accessors are unaffected, while default validate() and InfinityView::new run the canonical proof (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F3-R1-F1; row 1341 round 2)"
    );
    // The `Limits::max_decoded_bytes` field doc and the
    // `decoded_payload_bytes` divergence doc (rustdoc: strip the markers,
    // then flatten so the pin is on the words, not the line breaks).
    for relative in ["src/layout.rs", "src/ir.rs"] {
        let source = fs::read_to_string(repo_path(relative)).expect("source exists");
        let flat = source
            .replace("///", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for phrase in phrases {
            assert!(
                flat.contains(phrase),
                "{relative} must state {phrase} in the decoded-budget doc"
            );
        }
    }
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4 (row 1324): the public
    // `Limits::max_decoded_bytes` field doc was decode-only; it now states
    // the encode-side refusal, mirroring spec section 11. Slice the field
    // doc only (its opening sentence to the field declaration) so the pin
    // fails if the sentence leaves the field doc, even if the words survive
    // elsewhere in the file.
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F1 (row 1339): the
    // slice's left boundary used to be a whole-file `.find` of the doc's
    // opening phrase, so a duplicate of that phrase above the field would
    // widen the slice and keep the pin green. Anchor the slice on the
    // field declaration instead: walk back its contiguous `///` doc lines.
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let field_doc = max_decoded_bytes_field_doc(&layout);
    let flat = field_doc
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F3 (row 1400):
    // the two `contains` checks that stood here used to pin the refusal fragment and
    // the scope clause independently, with no whole-sentence tie and no
    // count, so detaching the scope clause -- closing the refusal with a
    // period and restating the clause elsewhere in the field doc -- kept
    // both checks green (row 1326 formal review, finding 3, LOW). The
    // field-doc sentence is pinned whole now, exactly once, with the same
    // three-assertion pin as section 11 (the sentences differ only in the
    // encoder-name list: five entry points here, two in the spec).
    assert_encode_side_refusal_pin_for(
        &flat,
        ENCODE_SIDE_REFUSAL_SENTENCE_FIELD_DOC,
        ENCODE_SIDE_REFUSAL_FRAGMENT_FIELD_DOC,
        "Limits::max_decoded_bytes field doc",
    );
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F4 (row 1342): the
    // boundedness sentence above was unqualified -- it claimed decoded
    // output is bounded by this ceiling plus the node arena while the
    // `String` slot of each constraint enum item was uncharged
    // (CAND-R2-INF-DEC-03-R3-F1-R1-F1; HIGH row 1234). Row 1234 charged
    // the slot, so the field doc now states the bound unqualified,
    // mirroring spec section 11 (docs/spec/layout.md:1084); the pin below
    // re-pins the closed-state wording (see
    // `assert_max_decoded_bytes_field_doc_pin`).
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F4-R1-F4-R1-F1
    // (row 1441): the row-1342 qualification said 'noted below', but the
    // carve-out sat ABOVE the sentence (:486-488), so the direction
    // dangled -- and the pin locked the wrong direction in. Row 1234
    // removed the carve-out entirely: the bound sentence is now
    // unqualified, the slot is named in the enumeration above it, and the
    // pin below (assert_max_decoded_bytes_field_doc_pin) re-pins the
    // unqualified bound, the slot's enumeration entry, and the absence
    // of any stale carve-out wording or dangling direction.
    assert_max_decoded_bytes_field_doc_pin(&flat);
    assert!(
        flat.contains("so an image the encoder returns under the default `EncodeOpts` (`mark_canonical: true`) decodes under `decode_with` with the same `limits`"),
        "Limits::max_decoded_bytes field doc must scope the encode-side round-trip to the default EncodeOpts (mark_canonical: true) (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F3; row 1341)"
    );
    assert!(
        flat.contains("`validate_with(verify_canonical:false)` (no materialisation) and the zero-copy view accessors are unaffected; default `validate()` and `InfinityView::new` run the canonical proof, whose decode leg is bounded by `max_decoded_bytes`."),
        "Limits::max_decoded_bytes field doc must qualify the validate/view unaffected claim: validate_with(verify_canonical:false) and the zero-copy view accessors are unaffected, while default validate() and InfinityView::new run the canonical proof (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F3-R1-F1; row 1341 round 2)"
    );
    // The `check_decoded_budget` doc: the qualified claim, the residual,
    // and the negative pin on the stale unqualified claim.
    let decode = fs::read_to_string(repo_path("src/decode.rs")).expect("src/decode.rs exists");
    let flat = decode
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains(
            "Every payload byte `decode_validated` is about to clone as owned data is charged here"
        ),
        "check_decoded_budget must qualify the charge claim to payload bytes"
    );
    assert!(
        flat.contains("each constraint enum item charges `size_of::<String>()`"),
        "check_decoded_budget must name the charged constraint enum-item slot"
    );
    assert!(
        !decode
            .contains("Every byte `decode_validated` is about to clone as owned data is charged"),
        "check_decoded_budget must not revert to the unqualified every-byte claim"
    );
    // The decode_budget_tests module doc states the same qualified claim.
    let budget_tests =
        fs::read_to_string(repo_path("tests/decode_budget_tests.rs")).expect("budget tests exist");
    let flat = budget_tests
        .replace("//!", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains("charging every cloned payload byte per use"),
        "decode_budget_tests header must state the qualified charge claim"
    );
    assert!(
        !flat.contains("charging every cloned byte per use"),
        "decode_budget_tests header must not revert to the unqualified every-byte claim"
    );
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F5 (LOW, row 1343):
/// the `Limits::max_decoded_bytes` field doc (src/layout.rs:496) and spec
/// section 11 (docs/spec/layout.md:1095) name the private
/// `check_prepared_decoded_budget` (src/canonical.rs:1554) in plain code.
/// A rename left stale docs in both places while the phrase pins stayed
/// green: the row-1324 pins assert the refusal wording, not the fn name.
/// The pin below ties the docs to the code: it asserts the fn name appears
/// as a definition in src/canonical.rs AND in the field-doc slice AND in
/// the section-11 slice, so a rename breaks the gate. The definition check
/// uses the trailing `(` (row-1315 precedent): `contains("fn
/// check_prepared_decoded_budget")` would also match a suffix-extended
/// rename. Slices, not whole files (rows 1329/1339 precedent): the
/// field-doc slice via `max_decoded_bytes_field_doc`, the spec slice via
/// `section_11`, so the pin fails if the name leaves either location even
/// when the words survive elsewhere in the file. Flattened (markers
/// stripped, whitespace-joined) so the pin is on the words, not the line
/// breaks -- robust to F2's in-flight row-1341 reword of the same sentence.
#[test]
fn field_doc_and_spec_name_the_decoded_budget_fn() {
    // The code definition: exact fn name, trailing `(`.
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    assert!(
        canonical.contains("fn check_prepared_decoded_budget("),
        "src/canonical.rs must still define check_prepared_decoded_budget (named by the field doc and the layout spec)"
    );
    // The field-doc slice (src/layout.rs).
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let field_doc = max_decoded_bytes_field_doc(&layout);
    let flat = field_doc
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains("check_prepared_decoded_budget"),
        "Limits::max_decoded_bytes field doc must name check_prepared_decoded_budget (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F5; row 1343)"
    );
    // Spec section 11 (docs/spec/layout.md).
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("check_prepared_decoded_budget"),
        "layout spec section 11 must name check_prepared_decoded_budget (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F5; row 1343)"
    );
}

/// CAND-R2-INF-DEC-03-R3-F1-R1-L5: the metadata-only accessors run the
/// shared decoded-bytes pre-pass, so they refuse on the TOTAL charge even
/// for record classes they never materialise (review of the 1027 fix,
/// finding F5). The L3 pin covers the charge enumeration; this pin covers
/// the accessor-side wording the L5 fix adds: the shared-pre-pass sentence
/// must appear in BOTH `decode_provenance_with` and
/// `decode_annotations_with` docs (counted, not merely present, so editing
/// one accessor's doc back to the bare "cheap metadata read" fails the
/// gate), and the `check_decoded_budget` doc must state the same
/// total-charge refusal. The phrases are pinned exactly and flattened so
/// the pin is on the words, not the line breaks (rustdoc `///` markers are
/// stripped first).
#[test]
fn metadata_accessors_document_the_shared_prepass() {
    let decode = fs::read_to_string(repo_path("src/decode.rs")).expect("src/decode.rs exists");
    let flat = decode
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let accessor_sentence =
        "the budget is enforced on the TOTAL decoded charge, not only on the record class this accessor materialises";
    assert_eq!(
        flat.matches(accessor_sentence).count(),
        2,
        "both metadata-only accessor docs must state the shared-pre-pass sentence"
    );
    assert!(
        flat.contains(
            "they refuse on the total charge even for record classes they never materialise"
        ),
        "check_decoded_budget must state the accessors refuse on the total charge"
    );
}

/// CAND-R2-INF-DEC-03-R3-F3-R1-L3: the binding-tuple charge must be
/// stated without architecture-specific byte counts (review of the 1029
/// fix, finding L3). The prose used to state the 64-bit sizes
/// unconditionally -- "56 bytes per binding" in spec section 11, the
/// `Limits::max_decoded_bytes` field doc and the `decoded_payload_bytes`
/// divergence doc, and "(24 bytes)" / "(32 bytes)" / "56 bytes per
/// binding" in the `check_decoded_budget` binding comment -- but on
/// 32-bit the tuples are 12 and 16 bytes (wasm32-wasip1 measurement by
/// the L1 item: per-binding charge 36, not 56), so every one of those
/// figures is false there while the code (which charges `size_of`) is
/// correct. The pins below fail if any location reverts to the literal:
/// the neutral phrase must appear exactly once in each of the three
/// enumeration sites (counted per file, L5 precedent), the decode.rs
/// binding comment must state the charge as `size_of` expressions, the
/// worked-example figure must carry its "on 64-bit" qualifier, and the
/// stale literal must occur nowhere in the five prose sites.
///
/// Scope limit, stated plainly: the per-file counts pin occurrences in
/// a file, not which doc block each sits in -- a phrase moved to a
/// different section of the same file still passes.
#[test]
fn binding_tuple_charge_is_architecture_neutral() {
    let neutral = "one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding";
    // The neutral phrase must appear exactly once in each enumeration
    // site: spec section 11, the Limits field doc, and the
    // decoded_payload_bytes divergence doc.
    for relative in ["docs/spec/layout.md", "src/layout.rs", "src/ir.rs"] {
        let text = fs::read_to_string(repo_path(relative)).expect("source exists");
        let flat = text
            .replace("///", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            flat.matches(neutral).count(),
            1,
            "{relative} must state the architecture-neutral binding-tuple phrase exactly once"
        );
    }
    // The decode.rs binding comment states the charge as size_of
    // expressions, and the worked-example figure carries its qualifier.
    let decode = fs::read_to_string(repo_path("src/decode.rs")).expect("src/decode.rs exists");
    // The binding comment uses `//`, not `///`, so strip both markers:
    // otherwise the `//` token sits inside the pinned sentence.
    let flat = decode
        .replace("///", " ")
        .replace("//", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains(
            "so `size_of::<(&str, NodeId)>()` plus `size_of::<(String, NodeId)>()` per binding are charged here"
        ),
        "decode.rs binding comment must state the per-binding charge as size_of expressions"
    );
    assert!(
        flat.contains("11,744,040 bytes of tuples on 64-bit"),
        "decode.rs worked-example figure must carry its on-64-bit qualifier"
    );
    // Negative pins: the stale 64-bit literals must occur nowhere in
    // the five prose sites.
    for relative in [
        "docs/spec/layout.md",
        "src/layout.rs",
        "src/ir.rs",
        "src/decode.rs",
        "src/validate.rs",
    ] {
        let text = fs::read_to_string(repo_path(relative)).expect("source exists");
        assert!(
            !text.contains("56 bytes per binding"),
            "{relative} must not state the stale 64-bit '56 bytes per binding'"
        );
        assert!(
            !text.contains("`(&str, NodeId)` (24 bytes)"),
            "{relative} must not state the stale 64-bit '(&str, NodeId) (24 bytes)'"
        );
        assert!(
            !text.contains("`(String, NodeId)` (32 bytes)"),
            "{relative} must not state the stale 64-bit '(String, NodeId) (32 bytes)'"
        );
    }
}

/// CAND-R2-INF-DEC-03-R3-F3-R1-L4: the binding charge must be documented
/// in the metadata-only accessor docs (review of the 1029 fix, finding
/// L4). The L5 pin covers the shared-pre-pass sentence; this pin covers
/// the binding sentence the L4 fix adds: the binding-charge sentence must
/// appear in BOTH `decode_provenance_with` and `decode_annotations_with`
/// docs (counted, not merely present, so editing one accessor's doc back
/// to naming only the extension tuples fails the gate), and the
/// `check_decoded_budget` doc must state the same binding charge reaches
/// the accessors. The phrases are pinned exactly and flattened so the pin
/// is on the words, not the line breaks (rustdoc `///` markers are
/// stripped first).
///
/// Scope limit, stated plainly: the per-file counts pin occurrences in a
/// file, not which doc block each sits in -- a phrase moved to a different
/// section of the same file still passes.
#[test]
fn metadata_accessors_document_the_binding_charge() {
    let decode = fs::read_to_string(repo_path("src/decode.rs")).expect("src/decode.rs exists");
    let flat = decode
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let binding_sentence =
        "Binding tuples are charged the same way (CAND-R2-INF-DEC-03-R3-F3-R1-L4): an image whose binding table pushes the total over the budget is refused here even though this accessor never materialises a binding tuple.";
    assert_eq!(
        flat.matches(binding_sentence).count(),
        2,
        "both metadata-only accessor docs must state the binding charge"
    );
    assert!(
        flat.contains(
            "Binding tuples are charged here too (CAND-R2-INF-DEC-03-R3-F3-R1-L4), so a binding flood refuses through those accessors as well"
        ),
        "check_decoded_budget must state the binding charge reaches the accessors"
    );
}

/// CAND-R2-INF-DEC-03-R3-F3-R1-L3-R1-F1: the remaining architecture-specific
/// charge figures in prose must be stated without 64-bit byte counts
/// (follow-up to the L3 fix, same defect class, different charges). The L3
/// fix made the binding-tuple charge architecture-neutral; the same 64-bit
/// figures stated unconditionally remained for the other charges. Every
/// figure below was verified live before rewording, by measuring
/// `size_of` on the 64-bit host and by executing the same probe under
/// wasmtime on wasm32-wasip1 (sizes-host.log, sizes-wasm-run.log):
/// `String` 24 -> 12, `Annotation` 40 -> 20, `ProvEntry` 64 -> 56,
/// `InterpPart` 24 -> 12, `(String, NodeId)` 32 -> 16,
/// `(u64, Vec<u8>)` 32 -> 24, `(&str, NodeId)` 24 -> 12 (L3), and the
/// worked-example totals move with them (50,000 annotations 2,000,000 ->
/// 1,000,000; 65,536 `ProvEntry` structs 4,194,304 -> 3,670,016; 65,536
/// extension tuples 2,097,152 -> 1,572,864; 1,048,576 field tuples
/// 33,554,432 -> 16,777,216; 65,536 member `String`s and 65,536 parts
/// 1,572,864 -> 786,432 each). Charge statements therefore state
/// `size_of` with no literal, and worked-example figures carry their
/// "on 64-bit" qualifier, exactly as the L3 fix does.
///
/// Three figures were verified target-INDEPENDENT and are deliberately
/// NOT reworded, pinned here so a later pass does not "fix" them:
/// `NodeId` is `u32` (ir.rs), measured 4 bytes on both targets, so the
/// "(4 bytes measured)" charge and the 8,388,608-byte elements-Vec total
/// (2,097,152 x 4) are true on every target; and the CSR term (24 bytes
/// per node + 12 per annotation) is `u32` arithmetic -- the CSR arrays
/// are `Vec<u32>` (`annotation_expr_csr`, validate.rs), the three Kahn
/// passes build only `Vec<u32>` / `VecDeque<u32>` arrays, and the code
/// computes `nodes * 24 + annotations * 12` literally, so the term is
/// true on every target and its existing pin is untouched. The
/// `validate_working_bytes` formula terms (`bindings * 24`,
/// `(prov_bytes / 16) * 64`) likewise described the code's literal
/// arithmetic at the time; on 32-bit those literals over-counted the true
/// allocation (12 per binding, 56 per `ProvEntry`) in the fail-closed
/// direction. That code observation is now fixed, not left alone: the
/// follow-up item CAND-R2-INF-DEC-03-R3-F3-R1-L3-R1-F1-R1-F1 replaced
/// both literals with `size_of` charges and reworded the formula doc the
/// same way (see `working_bytes_formula_states_size_of_charges`).
///
/// Scope limit, stated plainly: the per-file counts pin occurrences in
/// a file, not which doc block each sits in -- a phrase moved to a
/// different section of the same file still passes. The pins cover the
/// five prose files only; the `decode_budget_tests.rs` boundary-test
/// comments state the same 64-bit figures as host arithmetic for tests
/// that derive their boundaries from `size_of`, as the L3 item left
/// them, and are out of scope here.
#[test]
fn remaining_charge_figures_are_architecture_neutral() {
    // The decode.rs charge comments state the charge as `size_of`
    // expressions. The binding comment uses `//`, not `///`, so strip
    // both markers: otherwise the `//` token sits inside a pinned
    // sentence (L3 transform lesson).
    let decode = fs::read_to_string(repo_path("src/decode.rs")).expect("src/decode.rs exists");
    let flat = decode
        .replace("///", " ")
        .replace("//", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains("costs one `String` slot, charged at `size_of::<String>()`, plus its text, per referencing `SchemaField`"),
        "decode.rs String-slot comment must state the slot charge as a size_of expression"
    );
    assert!(
        flat.contains("materialises one `String`, charged at `size_of::<String>()`, per referencing `SchemaField`, even when it is empty"),
        "decode.rs enum-member comment must state the String charge as a size_of expression"
    );
    assert!(
        flat.contains("one `(String, NodeId)` tuple, charged at `size_of::<(String, NodeId)>()`, even when its name is empty"),
        "decode.rs field comment must state the field-tuple charge as a size_of expression"
    );
    assert!(
        flat.contains("materialises one `InterpPart`, charged at `size_of::<InterpPart>()`, in the parts Vec even when the part itself costs 0"),
        "decode.rs Interpolate comment must state the part charge as a size_of expression"
    );
    assert!(
        flat.contains("the slot charge covers the `InterpPart` enum itself in the Vec"),
        "decode.rs Interpolate comment must not restate the InterpPart size as a 24-byte literal"
    );
    assert!(
        flat.contains("one `Annotation` struct, charged at `size_of::<Annotation>()`, even when its kind carries no string"),
        "decode.rs annotation comment must state the struct charge as a size_of expression"
    );
    assert!(
        flat.contains("one `ProvEntry` struct, charged at `size_of::<ProvEntry>()`, even when its value carries no string"),
        "decode.rs provenance comment must state the struct charge as a size_of expression"
    );
    assert!(
        flat.contains("one `(u64, Vec<u8>)` tuple, charged at `size_of::<(u64, Vec<u8>)>()`, even when its payload is empty"),
        "decode.rs extension comment must state the tuple charge as a size_of expression"
    );
    // The validate.rs provenance comment states the same ProvEntry charge
    // as `size_of`: the code there charges `size_of::<ProvEntry>()`.
    let validate =
        fs::read_to_string(repo_path("src/validate.rs")).expect("src/validate.rs exists");
    let vflat = validate
        .replace("///", " ")
        .replace("//", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        vflat.contains("one `ProvEntry` struct, charged at `size_of::<ProvEntry>()`, on push"),
        "validate.rs provenance comment must state the ProvEntry charge as a size_of expression"
    );
    // Worked-example figures: every occurrence in decode.rs (the doc and
    // the per-charge comment that restates it) must carry the "on 64-bit"
    // qualifier. Count equality pins that no unqualified occurrence
    // survives anywhere in the file.
    for (bare, qualified) in [
        (
            "2,000,000 bytes of structs",
            "2,000,000 bytes of structs on 64-bit",
        ),
        (
            "2,097,152 bytes of tuples",
            "2,097,152 bytes of tuples on 64-bit",
        ),
        (
            "33,554,432 bytes of field Vecs",
            "33,554,432 bytes of field Vecs on 64-bit",
        ),
        (
            "1,572,864 bytes of member `String`s",
            "1,572,864 bytes of member `String`s on 64-bit",
        ),
        (
            "1,572,864 bytes of member Strings",
            "1,572,864 bytes of member Strings on 64-bit",
        ),
        (
            "1,572,864 bytes of parts Vec",
            "1,572,864 bytes of parts Vec on 64-bit",
        ),
        (
            "4,194,304 bytes of structs",
            "4,194,304 bytes of structs on 64-bit",
        ),
    ] {
        assert_eq!(
            flat.matches(bare).count(),
            flat.matches(qualified).count(),
            "every '{bare}' in decode.rs must carry its on-64-bit qualifier"
        );
        assert!(
            flat.matches(qualified).count() >= 1,
            "decode.rs must state the qualified figure '{qualified}' at least once"
        );
    }
    // Deliberately unqualified: the elements-Vec total is
    // target-independent (`NodeId` is `u32`, 4 bytes on both targets, so
    // 2,097,152 x 4 = 8,388,608 everywhere), and the `NodeId` charge
    // itself is 4 bytes on every target.
    assert!(
        flat.contains("2,097,152 copies of one Null (8,388,608 bytes of elements Vec under a 0-byte charge)"),
        "decode.rs Array worked example keeps its target-independent elements-Vec total unqualified"
    );
    assert!(
        flat.contains("materialising 8,388,608 bytes of elements Vec"),
        "decode.rs Array comment keeps its target-independent elements-Vec total unqualified"
    );
    assert!(
        flat.contains("one `NodeId` (4 bytes measured) in the elements Vec"),
        "decode.rs Array comment keeps its target-independent NodeId size"
    );
    // Deliberately unchanged: the CSR term is `u32` arithmetic, true on
    // every target, in both its prose sites.
    for relative in ["src/layout.rs", "docs/spec/layout.md"] {
        let text = fs::read_to_string(repo_path(relative)).expect("source exists");
        let f = text
            .replace("///", " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            f.contains("annotation-expression CSR arrays (24 bytes per node + 12 per annotation)"),
            "{relative} must keep the target-independent CSR term as stated"
        );
    }
    // Negative pins: the stale 64-bit literals must occur nowhere in the
    // five prose sites.
    for relative in [
        "docs/spec/layout.md",
        "src/layout.rs",
        "src/ir.rs",
        "src/decode.rs",
        "src/validate.rs",
    ] {
        let text = fs::read_to_string(repo_path(relative)).expect("source exists");
        for stale in [
            "`Annotation` struct (40 bytes measured)",
            "`ProvEntry` struct (64 bytes measured)",
            "`ProvEntry` struct (64 bytes)",
            "`String` slot (24 bytes)",
            "`String` (24 bytes measured)",
            "`InterpPart` (24 bytes measured)",
            "the 24-byte `InterpPart` enum",
            "`(String, NodeId)` tuple (32 bytes measured)",
            "`(u64, Vec<u8>)` tuple (32 bytes measured)",
        ] {
            assert!(
                !text.contains(stale),
                "{relative} must not state the stale 64-bit '{stale}'"
            );
        }
    }
}

/// CAND-R2-INF-DEC-03-R3-F3-R1-L3-R1-F1-R1-F1: the `validate_working_bytes`
/// formula doc and the two code charges it documents must state the
/// bindings and provenance terms as `size_of` expressions, not 64-bit
/// literals (follow-up to the L3-R1-F1 item, same defect class, in code
/// not prose; found by F1 while fixing the prose figures). The code
/// charged `bindings.saturating_mul(24)` and `prov_bytes / 16 * 64`,
/// while the true materialised sizes on 32-bit are 12 bytes per binding
/// (`(&str, NodeId)`, measured on wasm32-wasip1) and 56 bytes per
/// `ProvEntry` (measured on wasm32-wasip1; 64 bytes on 64-bit). The code
/// therefore over-counted those two terms on 32-bit, in the fail-closed
/// direction (the bound is larger than the true working set, so it
/// refuses earlier, never later). The formula doc described the code's
/// literal arithmetic and was accurate relative to the code, so it is
/// updated WITH the code fix, not reworded alone. Both sizes were
/// verified live before fixing, by measuring `size_of` on the 64-bit
/// host and by executing the same probe under wasmtime on wasm32-wasip1
/// (sizes-host.log, sizes-wasm-run.log): `(&str, NodeId)` 24 -> 12,
/// `ProvEntry` 64 -> 56.
///
/// The CSR term (`nodes * 24 + annotations * 12`) is NOT in scope: it is
/// `u32` arithmetic over `Vec<u32>` arrays (`annotation_expr_csr()`
/// returns `Result<(Vec<u32>, Vec<u32>)>`; the three Kahn passes build
/// only `Vec<u32>` / `VecDeque<u32>` arrays), target-independent, proven
/// in the L3-R1-F1 record section 1, and it is pinned here as
/// deliberately unchanged so a later pass does not "fix" it.
///
/// A behaviour test cannot discriminate on a 64-bit host (`size_of`
/// equals the literals there) -- this pin is the test, as in the
/// L2-R1-F1..F4 items. The negative controls are both levels, and they
/// discriminate on this host: the assertions match literal occurrences
/// in files on disk, so they discriminate on any host, 64-bit or
/// 32-bit -- no host-specific behaviour is involved.
///
/// Scope limit, stated plainly: the per-file counts pin occurrences in
/// a file, not which doc block each sits in -- a phrase moved to a
/// different section of the same file still passes. The negative pins
/// scan src/validate.rs only: the stale phrases are quoted as history
/// in this file's own doc comments (the L3-R1-F1 test above, and this
/// test's doc comment), so a whole-file scan of doc_gate.rs would trip
/// on its own discussion. The pins do not execute anything on a 32-bit
/// target -- no 32-bit run of the suite exists on this machine; the
/// 32-bit correctness of the charges rests on the live wasm32-wasip1
/// size measurement plus the identical `size_of` expressions in the
/// library charge, not on a 32-bit test run; none is claimed.
#[test]
fn working_bytes_formula_states_size_of_charges() {
    // R2-INF-DEC-03-R3-F3-R1-L3-R1-F1-R1-F1 (F1): the working-bytes charges
    // use `size_of`, not magic numbers, so the bound tracks the materialised
    // type sizes.
    //
    // R2-INF-ENC-02 (46e97fe) factored the bound computation out of
    // `validate_working_bytes` into the shared `layout::working_bytes_bound`
    // helper (encoder and decoder must agree exactly), and the f1/work merge
    // ported the two `size_of` charges into that helper. The pins therefore
    // split: the formula DOC still lives above `validate_working_bytes` in
    // validate.rs, while the CODE lives in layout.rs. The stale literals must
    // occur in NEITHER file.
    let validate =
        fs::read_to_string(repo_path("src/validate.rs")).expect("src/validate.rs exists");
    let vflat = validate
        .replace("///", " ")
        .replace("//", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    // Positive pins: the formula doc states both terms as `size_of`.
    assert!(
        vflat.contains("`bindings * size_of::<(&str, NodeId)>()`"),
        "validate.rs working-bytes formula doc must state the bindings term as a size_of expression"
    );
    assert!(
        vflat.contains("`(prov_bytes / 16) * size_of::<ProvEntry>()`"),
        "validate.rs working-bytes formula doc must state the provenance term as a size_of expression"
    );
    assert!(
        vflat.contains("charged at `size_of::<ProvEntry>()` per entry"),
        "validate.rs working-bytes formula doc must state the per-entry ProvEntry charge as a size_of expression"
    );
    // Positive pins: the code charges `size_of`, not literals (layout.rs holds
    // the shared helper now).
    assert!(
        layout.contains("bindings.saturating_mul(size_of::<(&str, NodeId)>() as u64)"),
        "layout::working_bytes_bound must charge bindings at size_of::<(&str, NodeId)>()"
    );
    assert!(
        layout.contains("prov_bytes / 16 * size_of::<ProvEntry>() as u64"),
        "layout::working_bytes_bound must charge provenance entries at size_of::<ProvEntry>()"
    );
    // Deliberately unchanged: the CSR term is `u32` arithmetic, true on
    // every target, in both its prose site and its code.
    assert!(
        vflat.contains("`nodes * 24 + annotations * 12`"),
        "validate.rs working-bytes formula doc must keep the target-independent CSR term as stated"
    );
    assert_eq!(
        layout.matches(".saturating_mul(24)").count(),
        1,
        "layout::working_bytes_bound must keep exactly one saturating_mul(24): the CSR nodes term"
    );
    assert_eq!(
        layout.matches("annotations.saturating_mul(12)").count(),
        1,
        "layout::working_bytes_bound must keep the CSR annotations term"
    );
    // Negative pins: the stale literals must occur nowhere in either file.
    for stale in [
        "`bindings * 24`",
        "`(prov_bytes / 16) * 64`",
        "~64 bytes per `ProvEntry`",
        "bindings.saturating_mul(24)",
        "prov_bytes / 16 * 64",
    ] {
        assert!(
            !validate.contains(stale),
            "validate.rs must not state the stale 64-bit '{stale}'"
        );
        assert!(
            !layout.contains(stale),
            "layout.rs must not state the stale 64-bit '{stale}'"
        );
    }
}

/// CAND-R2-INF-DEC02-OPT-C-R1-L3 (row 1145; review of the 1054 fix,
/// finding F3): the sweep docs in `src/ir.rs` used to state the wrong
/// edge orientation -- "one `(expr, subject)` edge" -- while the sweeps
/// traverse subject -> expression, the reverse of the public dependency
/// edge. The reworded sentence must appear in all three sweep docs
/// (`validate_structure`, `check_acyclic`, `check_depth`); the old
/// wording must appear in none of them; and the one surviving
/// `(expr, subject)` sentence -- the `edges_including_annotations`
/// doc, which states the TRUE public edge -- must stay exactly once,
/// so a future reword cannot silently "fix" the correct doc too.
/// Phrases are pinned exactly, not paraphrased, and flattened so the
/// pin is on the words, not the line breaks (rustdoc `///` markers are
/// stripped first).
#[test]
fn sweep_docs_state_subject_to_expression_orientation() {
    let reworded =
        "subject -> expression (the reverse of the public dependency edge; longest path is unchanged)";
    let stale = "one `(expr, subject)` edge per Constraint annotation";
    let public = "one edge `(expr, subject)` per Constraint annotation";
    let source = fs::read_to_string(repo_path("src/ir.rs")).expect("src/ir.rs exists");
    let flat = source
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        flat.matches(reworded).count(),
        3,
        "src/ir.rs must state the reversed-orientation sentence in all three sweep docs"
    );
    assert!(
        !flat.contains(stale),
        "src/ir.rs must not state the old (expr, subject) sweep wording anywhere"
    );
    assert_eq!(
        flat.matches(public).count(),
        1,
        "src/ir.rs must keep the correct (expr, subject) sentence in the edges_including_annotations doc exactly once"
    );
}

/// Strip `//` line comments, `/* ... */` block comments (which nest, as in
/// Rust), and the contents of string, byte-string, char, and raw-string
/// literals from Rust source, replacing each removed span with a single
/// space so tokens on either side cannot fuse. Newlines outside removed
/// spans are kept, so line-oriented slicing still works. A `'` opens a char
/// literal only in the `'x'` / `'\\'` forms; otherwise it is a lifetime
/// tick and is kept.
fn strip_comments_and_literals(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '/' && chars.get(i + 1) == Some(&'/') {
            out.push(' ');
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
            out.push(' ');
            i += 2;
            let mut depth = 1;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
        } else if chars[i] == '"' {
            out.push(' ');
            i = skip_quoted(&chars, i);
        } else if (chars[i] == 'b' || chars[i] == 'c') && chars.get(i + 1) == Some(&'"') {
            out.push(' ');
            i = skip_quoted(&chars, i + 1);
        } else if let Some((hashes, quote)) = raw_string_open(&chars, i) {
            out.push(' ');
            i = skip_raw_string(&chars, quote, hashes);
        } else if chars[i] == '\'' && is_char_literal(&chars, i) {
            out.push(' ');
            i = skip_quoted(&chars, i);
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// If `chars[i..]` starts a raw string (`r"..."`, `r#"..."#`, `br"..."`,
/// `cr"..."`), return the number of `#`s and the index of the opening `"`.
/// The opening `r` (or `b`/`c` prefix) must start a token, not continue an
/// identifier, so the `r` of `for` is never mistaken for a raw string.
fn raw_string_open(chars: &[char], i: usize) -> Option<(usize, usize)> {
    if i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_') {
        return None;
    }
    let mut j = i;
    if chars.get(j) == Some(&'b') || chars.get(j) == Some(&'c') {
        j += 1;
    }
    if chars.get(j) != Some(&'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while chars.get(j) == Some(&'#') {
        hashes += 1;
        j += 1;
    }
    if chars.get(j) == Some(&'"') {
        Some((hashes, j))
    } else {
        None
    }
}

/// Skip a `"..."` / `'x'` literal starting at `chars[start]` (the opening
/// quote) and return the index just past its closing quote (or the end of
/// input if unterminated). Backslash escapes inside are honoured.
fn skip_quoted(chars: &[char], start: usize) -> usize {
    let quote = chars[start];
    let mut i = start + 1;
    while i < chars.len() && chars[i] != quote {
        if chars[i] == '\\' {
            i += 1;
        }
        i += 1;
    }
    (i + 1).min(chars.len())
}

/// Skip a raw string whose opening `"` is at `chars[quote]`, with `hashes`
/// `#`s, and return the index just past its closing `"###` (or the end of
/// input if unterminated).
fn skip_raw_string(chars: &[char], quote: usize, hashes: usize) -> usize {
    let mut i = quote + 1;
    while i < chars.len() {
        if chars[i] == '"' {
            let mut ok = true;
            for k in 0..hashes {
                if chars.get(i + 1 + k) != Some(&'#') {
                    ok = false;
                    break;
                }
            }
            if ok {
                return (i + 1 + hashes).min(chars.len());
            }
        }
        i += 1;
    }
    chars.len()
}

/// True if `chars[i]` is the opening `'` of a char literal (`'x'`,
/// `'\\'`, `'\\u{...}'`): the `'` after next, or after an escape, closes
/// it. Any other `'` is a lifetime tick.
fn is_char_literal(chars: &[char], i: usize) -> bool {
    match chars.get(i + 1) {
        Some('\\') => true,
        Some(_) => chars.get(i + 2) == Some(&'\''),
        None => false,
    }
}

/// Arm-bound pin for `check_prepared_decoded_budget`: true only if the exact
/// `charge` statement occurs exactly once inside the `arm` slice of `body`.
/// Comments and string literals are stripped first (see
/// `strip_comments_and_literals`), and the slice runs from the arm header
/// to the next `Inode::` match arm, so a charge moved to another arm, or
/// left as a comment only (`//` or `/* ... */`) or inside a string literal,
/// returns false.
fn arm_has_exact_charge_once(body: &str, arm: &str, charge: &str) -> bool {
    let stripped = strip_comments_and_literals(body);
    let Some(start) = stripped.find(arm) else {
        return false;
    };
    let after = &stripped[start..];
    let end = after.find("\n            Inode::").unwrap_or(after.len());
    after[..end].matches(charge).count() == 1
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01 (HIGH, row 1307): the decoded-budget
/// mirror is CLOSED. `check_prepared_decoded_budget` (`src/canonical.rs`)
/// must charge the four slot classes `decode::check_decoded_budget`
/// charges -- one `NodeId` per Array child, one `InterpPart` per
/// Interpolate part, one `String` slot per type-enum member per referencing
/// `SchemaField`, and one `String` slot per constraint enum item -- each as
/// a `size_of` expression inside the function body, and the rustdoc must
/// state the unconditional round-trip claim with no three-class exception
/// left in any of the four places row 1296 added it. The pin is arm-bound,
/// not a prose substring: each charge statement must occur exactly once
/// inside its own arm (comments and string literals stripped first), so
/// removing any one arm, moving a charge to another arm, or leaving only
/// a comment (`//` or `/* ... */`) or a string literal holding the
/// statement fails this gate; the in-tree negative controls and the
/// row-1318 / row-1388 records prove it. The constraint-enum-item
/// `String` slot is charged on BOTH sides
/// (CAND-R2-INF-DEC-03-R3-F1-R1-F1, row 1234) and IS pinned here as the
/// fourth arm.
#[test]
fn prepared_decoded_budget_mirror_is_closed() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    // Slice out the `check_prepared_decoded_budget` body: from its signature
    // to the next top-level `fn` (`normalize`).
    let start = canonical
        .find("fn check_prepared_decoded_budget")
        .expect("the mirror fn exists");
    let body = &canonical[start..];
    let end = body
        .find("\nfn ")
        .expect("a following top-level fn bounds the mirror fn");
    let body = &body[..end];
    // Row 1390: one constant for the bare `NodeId` charge. The table pin
    // below, the bare-form assert and the negative controls previously
    // held three separate literals of this exact string; a drift between
    // them made the controls pass vacuously (the helper returns false
    // for an absent string, and a negated assert on false passes). A
    // single source of truth removes the drift class.
    const NODE_ID_CHARGE: &str = "charge(&mut total, std::mem::size_of::<NodeId>() as u64)?;";
    // One exact `size_of` charge statement per arm, occurring exactly once
    // inside its OWN arm (the Table/binding arms use the tuple form
    // `size_of::<(String, NodeId)>()`, never the bare forms below).
    for (arm, charge) in [
        ("Inode::Array {", NODE_ID_CHARGE),
        (
            "Inode::Interpolate {",
            "charge(&mut total, std::mem::size_of::<InterpPart>() as u64)?;",
        ),
        (
            "Inode::SchemaField(",
            "charge(&mut total, std::mem::size_of::<String>() as u64)?;",
        ),
        (
            "Inode::Constrained {",
            "charge(&mut total, std::mem::size_of::<String>() as u64)?;",
        ),
    ] {
        assert!(
            arm_has_exact_charge_once(body, arm, charge),
            "check_prepared_decoded_budget must charge {charge} exactly once in its {arm} arm"
        );
    }
    // The tuple form must NOT satisfy the bare form: the Table arm holds the
    // tuple charge, not a bare `NodeId` charge.
    assert!(
        !arm_has_exact_charge_once(body, "Inode::Table {", NODE_ID_CHARGE),
        "the Table arm must not satisfy the bare size_of::<NodeId>() charge"
    );
    // The positive pin for the Table arm (row 1389): the tuple charge must
    // be present exactly once in the Table arm. The bare-form assert above
    // only proves the bare form is ABSENT; without this assert, deleting
    // the tuple charge -- or the whole arm -- still passes the gate (the
    // row-1389 probe proves it live against the real file).
    assert!(
        arm_has_exact_charge_once(
            body,
            "Inode::Table {",
            "charge(&mut total, std::mem::size_of::<(String, NodeId)>() as u64)?;"
        ),
        "the Table arm must charge the (String, NodeId) tuple exactly once"
    );
    // In-tree negative control over MUTATED source strings: the helper must
    // FAIL (return false) when a charge is moved to another arm, or left as
    // a comment only (`//`, `/* ... */`, nested) or inside a string
    // literal. (The live negative controls in the row-1318 and row-1388
    // records prove the same against the real file.)
    // Row 1390 pre-condition (case (b)): the helper must still return TRUE
    // on the UNMUTATED body for the exact charge the controls mutate. If
    // the charge literal drifted from the body, every `replacen` below
    // would no-op and every negated assertion would pass vacuously (the
    // helper returns false for an absent string). This assert fails loudly
    // instead.
    assert!(
        arm_has_exact_charge_once(body, "Inode::Array {", NODE_ID_CHARGE),
        "row 1390: the NodeId charge must be present exactly once in the Array arm before the negative controls mutate it"
    );
    // (i) NodeId charge moved from the Array arm into the Table arm: remove
    // it from the Array arm and put the bare form in place of the Table
    // arm's tuple charge (the first tuple-form occurrence is the Table arm's;
    // the second is the bindings charge at canonical.rs:1703).
    let moved = body.replacen(NODE_ID_CHARGE, "", 1).replacen(
        "charge(&mut total, std::mem::size_of::<(String, NodeId)>() as u64)?;",
        NODE_ID_CHARGE,
        1,
    );
    // Row 1390 pre-condition (case (a)): the second `replacen` above must
    // really have placed the charge in the Table arm. If the tuple charge
    // were rewritten (e.g. `core::mem`), the second `replacen` would no-op
    // and `moved` would degrade to a pure deletion, which the Array-arm
    // assertion below would still catch -- but only as a deletion, not as
    // the intended move. This assert fails loudly instead.
    assert!(
        arm_has_exact_charge_once(&moved, "Inode::Table {", NODE_ID_CHARGE),
        "row 1390: the moved NodeId charge must be present exactly once in the Table arm"
    );
    assert!(
        !arm_has_exact_charge_once(&moved, "Inode::Array {", NODE_ID_CHARGE),
        "a NodeId charge moved out of the Array arm must fail the pin"
    );
    // (ii) Array-arm charge replaced by a `//` comment only.
    let commented = body.replacen(
        NODE_ID_CHARGE,
        "// charge(&mut total, std::mem::size_of::<NodeId>() as u64)?;",
        1,
    );
    // Row 1390 guard: the mutated string must actually contain the intended
    // `//`-comment form of the charge. The payload above is a separate
    // literal; if it drifted from the const, the assertion below would
    // still pass (the charge is gone either way) without ever testing that
    // a `//`-comment charge is stripped.
    assert!(
        commented.contains(&format!("// {NODE_ID_CHARGE}")),
        "row 1390: the // comment form of the NodeId charge must actually be present in the mutated string"
    );
    assert!(
        !arm_has_exact_charge_once(&commented, "Inode::Array {", NODE_ID_CHARGE),
        "a comment-only NodeId charge must fail the pin"
    );
    // (iii) Array-arm charge replaced by a `/* ... */` block comment only
    // (row 1388: the pre-fix helper stripped `//` only, so the
    // block-comment form passed the pin and the gate stayed green).
    let block_commented = body.replacen(
        NODE_ID_CHARGE,
        "/* charge(&mut total, std::mem::size_of::<NodeId>() as u64)?; */",
        1,
    );
    // Row 1390 guard: the mutated string must actually contain the intended
    // `/* ... */` block-comment form of the charge. The payload above is a separate
    // literal; if it drifted from the const, the assertion below would
    // still pass (the charge is gone either way) without ever testing that
    // a `/* ... */` block-comment charge is stripped.
    assert!(
        block_commented.contains(&format!("/* {NODE_ID_CHARGE} */")),
        "row 1390: the block-comment form of the NodeId charge must actually be present in the mutated string"
    );
    assert!(
        !arm_has_exact_charge_once(&block_commented, "Inode::Array {", NODE_ID_CHARGE),
        "a block-comment-only NodeId charge must fail the pin"
    );
    // (iv) Array-arm charge inside a raw-string literal only (row 1388:
    // the pre-fix helper kept string contents, so the statement text
    // inside `r#"..."#` passed the pin).
    let raw_stringed = body.replacen(
        NODE_ID_CHARGE,
        "let _ = r#\"charge(&mut total, std::mem::size_of::<NodeId>() as u64)?;\"#;",
        1,
    );
    // Row 1390 guard: the mutated string must actually contain the intended
    // raw-string form of the charge. The payload above is a separate
    // literal; if it drifted from the const, the assertion below would
    // still pass (the charge is gone either way) without ever testing that
    // a raw-string charge is stripped.
    assert!(
        raw_stringed.contains(&format!("r#\"{NODE_ID_CHARGE}\"#")),
        "row 1390: the raw-string form of the NodeId charge must actually be present in the mutated string"
    );
    assert!(
        !arm_has_exact_charge_once(&raw_stringed, "Inode::Array {", NODE_ID_CHARGE),
        "a raw-string NodeId charge must fail the pin"
    );
    // (v) Array-arm charge inside a nested block comment: the charge sits
    // after an inner `*/`, so only a nesting-aware strip removes it.
    let nested_commented = body.replacen(
        NODE_ID_CHARGE,
        "/* outer /* inner */ charge(&mut total, std::mem::size_of::<NodeId>() as u64)?; */",
        1,
    );
    // Row 1390 guard: the mutated string must actually contain the intended
    // nested-block-comment form of the charge. The payload above is a separate
    // literal; if it drifted from the const, the assertion below would
    // still pass (the charge is gone either way) without ever testing that
    // a nested-block-comment charge is stripped.
    assert!(
        nested_commented.contains(&format!("/* outer /* inner */ {NODE_ID_CHARGE} */")),
        "row 1390: the nested-block-comment form of the NodeId charge must actually be present in the mutated string"
    );
    assert!(
        !arm_has_exact_charge_once(&nested_commented, "Inode::Array {", NODE_ID_CHARGE),
        "a nested-block-comment NodeId charge must fail the pin"
    );
    // The fn doc states the unconditional mirror claim, and no three-class
    // exception survives in this file.
    let flat = canonical
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        flat.contains(
            "mirrored here over `Prepared`, term for term with `decode::check_decoded_budget`"
        ),
        "check_prepared_decoded_budget doc must state the unconditional term-for-term mirror"
    );
    assert!(
        !canonical.contains("except for three slot classes"),
        "canonical.rs must not carry the three-class exception"
    );
    assert!(
        !canonical.contains("closing the mirror is a follow-up"),
        "canonical.rs must not carry the follow-up note"
    );
    assert!(
        !canonical.contains("three omissions"),
        "canonical.rs must not carry the three-omissions note"
    );
    // The `encode_with_limits` rustdoc states the same unconditional claim.
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("src/encode.rs exists");
    let eflat = encode
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        eflat.contains(
            "so the image this returns decodes under `decode_with` with the same `limits`, including the decode-materialisation budget"
        ),
        "encode_with_limits rustdoc must state the unconditional round-trip claim"
    );
    assert!(
        !encode.contains("except for three decoded-budget slot classes"),
        "src/encode.rs must not carry the three-class exception"
    );
    assert!(
        !encode.contains("closing the mirror is a follow-up"),
        "src/encode.rs must not carry the follow-up note"
    );
    // The CHANGELOG entry states the closed mirror, not the exception.
    let changelog = fs::read_to_string(repo_path("CHANGELOG.md")).expect("CHANGELOG.md exists");
    assert!(
        !changelog.contains("except for three decoded-budget slot classes"),
        "CHANGELOG.md must not carry the three-class exception"
    );
    assert!(
        !changelog.contains("closing the mirror is a follow-up"),
        "CHANGELOG.md must not carry the follow-up note"
    );
}

/// Slice section 11 (heading "## 11. Limits" to the next "\n## 12.") out of
/// a spec string. The start marker matches the EXACT heading line
/// (`"\n## 11. Limits\n"`, skipping the newline), and must occur exactly
/// once, so a quoted heading, an inline-code mention, or a TOC-like line
/// earlier in the spec cannot move the slice start
/// (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1, row 1325), and neither can
/// a line-start duplicate: a duplicated heading, a "## 11. Limits (draft)"
/// line, or the same line inside an HTML comment or fence earlier in the spec
/// used to win the first-match search and move the slice start
/// (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F1-R1-F1, row 1394 -- the
/// trailing "\n" rules out the suffixed forms, the single-occurrence assert
/// fails closed on a true duplicate). The end marker is fence-aware
/// (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2-R1-F4, row 1336): a
/// "## 12." line inside a fenced code block in section 11 does not end the
/// slice -- only the first "## 12." at a line start outside a fence does.
/// Row 1396: generic hardened section slicer. `section(spec, n, title)`
/// returns the slice of `spec` starting at the exact heading line
/// `## {n}. {title}` and ending just before the next top-level section
/// heading `## {n + 1}.` -- preserving the three row-1394/1325/1336
/// properties of the old `section_11`: exact-line match (the marker
/// carries both surrounding newlines), an explicit single-occurrence
/// assert (a duplicate heading panics here, distinguishable from the
/// missing-heading panic below it), and a fence-aware end search
/// (a `## {n + 1}.` line inside a fenced code block does not end the
/// slice). The six sibling gates that did their own first-match
/// unanchored `.find("## 11. Limits")` / `.find("## 6. Canonical form")`
/// slices now call this helper (row 1396).
fn section<'a>(spec: &'a str, n: u32, title: &str) -> &'a str {
    // Row 1394: exact heading line, single occurrence. `match_indices`
    // returns the index of the leading '\n', so `first + 1` lands at the
    // '#', exactly as the old `find("\n## 11. Limits")` + 1 did; the
    // trailing "\n" is what makes the match exact-line. A duplicate heading
    // panics here on an explicit assert (not the missing-heading panic
    // below it), so the two failure modes stay distinguishable.
    let marker = format!("\n## {n}. {title}\n");
    let mut hits = spec.match_indices(&marker);
    let (first, _) = hits
        .next()
        .unwrap_or_else(|| panic!("layout spec has a section {n}"));
    assert!(
        hits.next().is_none(),
        "layout spec must have exactly one section {n} heading (row 1396: a duplicate line-start heading would let a fake section {n} win the slice)"
    );
    let start = first + 1;
    let section = &spec[start..];
    // The end search skips "## {n + 1}." lines inside fenced code blocks
    // (row 1336): a fenced example earlier in the section would otherwise
    // end the slice early. Track ``` fence opens/closes while scanning
    // line starts; the first "## {n + 1}." at a line start OUTSIDE a fence ends
    // the slice. The panic below keeps the row-1397/1401 no-next-section
    // behavior (fail-closed); the start search is the row-1325 anchor as
    // hardened by row 1394 (exact heading line, single occurrence).
    let next_marker = format!("## {}.", n + 1);
    let mut in_fence = false;
    let mut offset: usize = 0;
    let mut end: Option<usize> = None;
    for line in section.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        if body.trim_start().starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence && body.starts_with(&next_marker) {
            // `end` is the index of the '\n' preceding this line, matching
            // the old `find("\n## {n + 1}.")` result; the slice starts with the
            // "## {n}. {title}" heading, so this line is never first.
            end = Some(offset.saturating_sub(1));
            break;
        }
        offset += line.len();
    }
    let end = end.unwrap_or_else(|| panic!("a section {} bounds section {n}", n + 1));
    &section[..end]
}

/// Row 1396: thin delegate kept so the row-1395 meta-test
/// (`layout_spec_encode_side_gate_source_calls_section_11`) and the
/// existing `section_11(&spec)` call sites keep working unchanged: the
/// encode-side gate must still slice section 11 through a
/// `section_11(&spec)` call, not through the generic helper directly.
fn section_11(spec: &str) -> &str {
    section(spec, 11, "Limits")
}

/// The whole normative encode-side refusal sentence in layout.md section 11,
/// flattened (whitespace-joined, so the pin is on the words, not the line
/// breaks). The scope clause is part of the sentence itself: detaching it --
/// deleting it from the sentence and restating it anywhere else in section 11
/// -- used to keep the gate green, because the refusal fragment and the scope
/// clause were pinned by two independent `contains` checks (row 1326,
/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2).
const ENCODE_SIDE_REFUSAL_SENTENCE: &str = "`encode_with_limits`/`encode` refuse what the same-profile decoder refuses on `max_decoded_bytes`: the encode side charges the same decoded budget over the charged slots (`check_prepared_decoded_budget`, CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image the encoder returns under the default `EncodeOpts` (`mark_canonical: true`) decodes under `decode_with` with the same `limits`.";

/// The refusal fragment inside `ENCODE_SIDE_REFUSAL_SENTENCE`: the bare
/// refusal clause without the scope clause. Row 1398
/// (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F1, LOW): the
/// whole-sentence pin dropped the old fragment-uniqueness invariant --
/// `count(S) == 1` does not bound `count(F)` -- so appending a second
/// sentence carrying this fragment kept the pin green while section 11
/// carried an unscoped (overclaiming) refusal sentence, precisely the
/// row-1321/F2 harm. The fragment is a strict prefix of the sentence, so
/// on the live spec both counts are 1.
const ENCODE_SIDE_REFUSAL_FRAGMENT: &str = "`encode_with_limits`/`encode` refuse what the same-profile decoder refuses on `max_decoded_bytes`";

/// The whole normative encode-side refusal sentence in the
/// `Limits::max_decoded_bytes` field doc (src/layout.rs), flattened. It is
/// the same sentence as `ENCODE_SIDE_REFUSAL_SENTENCE` except for the
/// encoder-name list: the field doc names all five entry points
/// (`encode_with_limits`/`encode`/`encode_into_with_limits`/
/// `encode_into_with`/`encode_into`), the spec names the two canonical
/// ones (row 1344: the tails must agree, the name lists deliberately
/// differ). The scope clause is identical in both. Row 1400
/// (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F3, LOW): the gate
/// test below pinned this sentence by two independent `contains` checks --
/// the refusal fragment and the scope clause -- with no whole-sentence tie
/// and no count, so detaching the scope clause kept both checks green. The
/// pin below is the same whole-sentence pin as the section-11 one, with
/// this sentence.
const ENCODE_SIDE_REFUSAL_SENTENCE_FIELD_DOC: &str = "`encode_with_limits`/`encode`/`encode_into_with_limits`/`encode_into_with`/`encode_into` refuse what the same-profile decoder refuses on `max_decoded_bytes`: the encode side charges the same decoded budget over the charged slots (`check_prepared_decoded_budget`, CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image the encoder returns under the default `EncodeOpts` (`mark_canonical: true`) decodes under `decode_with` with the same `limits`.";

/// The refusal fragment inside `ENCODE_SIDE_REFUSAL_SENTENCE_FIELD_DOC`:
/// the bare refusal clause without the scope clause (row 1400).
const ENCODE_SIDE_REFUSAL_FRAGMENT_FIELD_DOC: &str = "`encode_with_limits`/`encode`/`encode_into_with_limits`/`encode_into_with`/`encode_into` refuse what the same-profile decoder refuses on `max_decoded_bytes`";

/// Pin the whole encode-side refusal sentence as one flattened fragment, and
/// exactly once -- and pin the refusal fragment itself exactly once, so a
/// second sentence carrying the fragment cannot hide beside the normative
/// one (row 1398). Shared by the gate tests below and the meta-tests, so each
/// meta-test replays the gate's actual pin rather than a copy: reverting
/// this pin to the old independent checks makes the meta-tests fail.
/// `location` names the pinned text in the panic messages (section 11 or
/// the field doc). Row 1400: the field-doc sentence names five entry points
/// where the section-11 sentence names two, so the pin takes the sentence
/// and fragment as parameters instead of closing over the section-11
/// consts; the three assertions are identical at both call sites.
fn assert_encode_side_refusal_pin_for(flat: &str, sentence: &str, fragment: &str, location: &str) {
    assert!(
        flat.contains(sentence),
        "{location} must state the encode-side refusal as one sentence, with the scope clause tied to the refusal (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2)"
    );
    assert_eq!(
        flat.matches(fragment).count(),
        1,
        "{location} must state the encode-side refusal exactly once (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F1): the refusal fragment must occur only inside the single normative sentence"
    );
    assert_eq!(
        flat.matches(sentence).count(),
        1,
        "{location} must state the encode-side refusal exactly once (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2)"
    );
}

fn assert_encode_side_refusal_pin(flat: &str) {
    assert_encode_side_refusal_pin_for(
        flat,
        ENCODE_SIDE_REFUSAL_SENTENCE,
        ENCODE_SIDE_REFUSAL_FRAGMENT,
        "layout spec section 11",
    );
}

/// The seven charged-slot phrases the decoded-budget docs must enumerate
/// (spec section 11 and the `Limits::max_decoded_bytes` field doc): one
/// slot per charged location, pinned exactly, not paraphrased. Single
/// source of truth for the gate test below (which also pins the same
/// phrases against the whole-file flats of `src/layout.rs` / `src/ir.rs`)
/// and for `assert_charged_slot_phrases`.
const CHARGED_SLOT_PHRASES: [&str; 7] = [
    "one `(u64, Vec<u8>)` tuple per extension",
    "one `(String, NodeId)` tuple per table or schema-table field",
    "one `NodeId` per array child",
    "one `InterpPart` per Interpolate part",
    "one `String` slot per type-enum member per referencing `SchemaField`",
    "one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding",
    "the `String` slot of each constraint enum item",
];

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F1 (LOW, row 1403):
/// the section-11 phrase loop of
/// `decoded_budget_docs_enumerate_every_charged_slot` used to be inline,
/// so no test asserted the loop itself used the section-11 slice: a later
/// refactor changing `let section = section_11(&spec)` back to `spec` (or
/// dropping the slice) left the full suite green, because all seven
/// phrases already live in section 11 -- the exact regression row 1329
/// fixed silently returned. The loop is factored here so the row-1403
/// meta-test
/// (`decoded_budget_docs_charged_slot_phrases_pin_rejects_section_12_mutation`)
/// can replay the section-12 mutation against the gate's actual pin: with
/// the pin reverted to the whole file the meta-test FAILS (no panic).
fn assert_charged_slot_phrases(flat: &str) {
    for phrase in CHARGED_SLOT_PHRASES {
        assert!(
            flat.contains(phrase),
            "layout spec section 11 must state {phrase}"
        );
    }
}

/// The whole contiguous charged-slot enumeration paragraph in spec
/// section 11 (docs/spec/layout.md:1085-1093), flattened
/// (whitespace-joined, so the pin is on the words, not the line breaks).
/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F3 (LOW, row
/// 1405): the seven phrases in `CHARGED_SLOT_PHRASES` were pinned by
/// placement-free `contains` only, so deleting the enumeration clause
/// from section 11 and restating it as an HTML comment or fenced
/// example elsewhere in section 11 kept the gate green -- flattening
/// keeps comment/fence text. The enumeration is therefore pinned as one
/// contiguous fragment, in SPEC order (extension, table-field, array
/// child, Interpolate part, constraint-enum item, type-enum member,
/// binding): the constraint-enum phrase sits 5th in the spec but LAST
/// in `CHARGED_SLOT_PHRASES`, so this fragment is derived from the live
/// spec text, NOT assembled from the const. The fragment starts at the
/// paragraph's "On top of the payload bytes" preamble and ends at the
/// per-binding parenthetical, so a restatement of the seven phrases
/// alone -- without the preamble -- cannot satisfy it.
const CHARGED_SLOT_ENUMERATION: &str = "On top of the payload bytes the budget charges one `Annotation` struct per annotation, one `ProvEntry` struct per provenance entry, one `(u64, Vec<u8>)` tuple per extension, one `(String, NodeId)` tuple per table or schema-table field, one `NodeId` per array child, one `InterpPart` per Interpolate part, the `String` slot of each constraint enum item, one `String` slot per type-enum member per referencing `SchemaField`, and one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding (charged at their `size_of`, so the per-binding charge is architecture-dependent)";

/// Pin the charged-slot enumeration as one contiguous fragment, exactly
/// once, on the section-11 flat -- the same contains + exactly-once
/// shape as `assert_encode_side_refusal_pin_for`. Shared by the gate
/// test below and the row-1405 meta-tests, so each meta-test replays
/// the gate's actual pin rather than a copy: reverting this pin to the
/// old contains-only loop makes the meta-tests fail (no panic).
fn assert_charged_slot_enumeration(flat: &str) {
    assert!(
        flat.contains(CHARGED_SLOT_ENUMERATION),
        "layout spec section 11 must state the charged slots as one contiguous enumeration (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F3; row 1405)"
    );
    assert_eq!(
        flat.matches(CHARGED_SLOT_ENUMERATION).count(),
        1,
        "layout spec section 11 must state the charged-slot enumeration exactly once (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F3; row 1405): a second copy elsewhere in section 11 cannot hide beside the normative one"
    );
}

/// Slice the cap sentence out of the flattened section-11 text and assert
/// it mentions the node arena nowhere, in any capitalisation (row 1348,
/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R3-F2, LOW). The old pin
/// anchored `cap_start` mid-sentence at "`max_decoded_bytes` (default", so
/// any "arena" before that marker was unchecked, and its
/// `contains("arena")` was case-sensitive, so "(Node Arena included)"
/// passed too. The slice now starts at the sentence start, "`Limits`
/// additionally bounds decoded output:", and both markers are asserted
/// exactly once, so a duplicate copy elsewhere in section 11 cannot hide
/// a doctored sentence. Hoisted to a helper so the row-1348 meta-test can
/// replay the same pin the gate uses against mutated flats.
fn assert_cap_sentence_excludes_arena(flat: &str) {
    assert_eq!(
        flat.matches("`Limits` additionally bounds decoded output:")
            .count(),
        1,
        "layout spec section 11 must state the decoded-output cap sentence exactly once (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R3-F2; row 1348)"
    );
    assert_eq!(
        flat.matches("(INF-01, R2-INF-DEC-01).").count(),
        1,
        "layout spec section 11 must end the decoded-output cap sentence exactly once (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R3-F2; row 1348)"
    );
    let cap_start = flat
        .find("`Limits` additionally bounds decoded output:")
        .expect("layout spec section 11 has the decoded-output cap sentence");
    let cap_end = flat[cap_start..]
        .find("(INF-01, R2-INF-DEC-01).")
        .expect("layout spec section 11 has the cap sentence end marker")
        + cap_start
        + "(INF-01, R2-INF-DEC-01).".len();
    let cap_sentence = &flat[cap_start..cap_end];
    assert!(
        !cap_sentence.to_ascii_lowercase().contains("arena"),
        "layout spec section 11 must not place the node arena inside the max_decoded_bytes cap sentence (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3)"
    );
}

/// The bound fragment in the `Limits::max_decoded_bytes` field doc
/// (rows 1342/1441, closed by row 1234): the decoded-output bound stated
/// unqualified -- true now that the constraint-enum-item `String` slot is
/// charged (CAND-R2-INF-DEC-03-R3-F1-R1-F1, row 1234) and no carve-out
/// qualifies it.
const MAX_DECODED_BYTES_BOUND_FRAGMENT: &str =
    "decoded output is bounded by this ceiling plus the node arena";

/// The constraint-enum-item slot fragment in the `Limits::max_decoded_bytes`
/// field doc (row 1234): the slot named in the enumeration, in place.
/// Hoisted to a const so the field-doc pin and the row-1441 meta-test share
/// one fragment.
const MAX_DECODED_BYTES_CONSTRAINT_ENUM_SLOT_FRAGMENT: &str =
    "the `String` slot of each constraint enum item (CAND-R2-INF-DEC-03-R3-F1-R1-F1)";

/// Slice the `Limits::max_decoded_bytes` field doc out of `src/layout.rs`:
/// the field declaration, walked back over its contiguous `///` doc lines.
/// (Row 1339: anchoring on the field declaration, not a whole-file `.find`
/// of the doc's opening phrase, so a duplicate phrase above the field
/// cannot widen the slice.)
fn max_decoded_bytes_field_doc(layout: &str) -> &str {
    let field_at = layout
        .find("pub max_decoded_bytes: u64")
        .expect("max_decoded_bytes field exists");
    let field_line_start = layout[..field_at].rfind('\n').map_or(0, |i| i + 1);
    let mut doc_start = field_line_start;
    while doc_start > 0 {
        let prev_line_start = layout[..doc_start - 1].rfind('\n').map_or(0, |i| i + 1);
        if layout[prev_line_start..doc_start]
            .trim_start()
            .starts_with("///")
        {
            doc_start = prev_line_start;
        } else {
            break;
        }
    }
    &layout[doc_start..field_line_start]
}

/// Pin the `Limits::max_decoded_bytes` field-doc bound (rows 1342/1441,
/// closed by row 1234): the positive pin on the unqualified bound, the
/// negative pins on any stale carve-out wording, and the positive pin on
/// the constraint-enum-item slot's enumeration entry -- the row-1441 gap
/// was that deleting the carve-out left all three row-1342 pins green.
/// Hoisted to a helper so the row-1441 meta-test can replay the
/// detachment against the same pin the gate uses.
fn assert_max_decoded_bytes_field_doc_pin(flat: &str) {
    assert!(
        flat.contains(MAX_DECODED_BYTES_BOUND_FRAGMENT),
        "Limits::max_decoded_bytes field doc must state the decoded-output bound unqualified (CAND-R2-INF-DEC-03-R3-F1-R1-F1; row 1234 charged the constraint-enum-item slot, so no carve-out qualifies the bound)"
    );
    assert!(
        !flat.contains("apart from the uncharged"),
        "Limits::max_decoded_bytes field doc must not keep the stale uncharged-slot qualifier on the decoded-output bound (CAND-R2-INF-DEC-03-R3-F1-R1-F1; row 1234)"
    );
    assert!(
        !flat.contains("not yet charged"),
        "Limits::max_decoded_bytes field doc must not keep the stale not-yet-charged carve-out sentence (CAND-R2-INF-DEC-03-R3-F1-R1-F1; row 1234)"
    );
    assert!(
        !flat.contains("noted below"),
        "Limits::max_decoded_bytes field doc must not point at the carve-out with a dangling direction: the carve-out sits above the bound sentence, so 'noted below' has no referent (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F4-R1-F4-R1-F1; row 1441)"
    );
    assert!(
        flat.contains(MAX_DECODED_BYTES_CONSTRAINT_ENUM_SLOT_FRAGMENT),
        "Limits::max_decoded_bytes field doc must name the constraint-enum-item `String` slot in the enumeration (CAND-R2-INF-DEC-03-R3-F1-R1-F1; row 1234)"
    );
}

/// The enumeration/encode-claim adjacency fragment in layout.md section 11
/// (rows 1335/1414, closed by row 1234): the slot-enumeration sentence
/// immediately followed by the encode-claim start, flattened
/// (whitespace-joined, so the pin is on the words, not the line breaks).
/// The carve-out sentence it replaces is gone -- row 1234 charged the slot,
/// so the enumeration itself is now the encode claim's local referent for
/// "the charged slots". Hoisted to a const so the exactly-once pin below
/// shares one fragment instead of two copies.
const SLOT_ENUMERATION_ENCODE_ADJACENCY: &str =
    "allocates a full struct or tuple on push. `encode_with_limits`/`encode` refuse";

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4 (LOW, row 1320): the normative
/// spec was not updated for the closed mirror (row 1307): layout.md
/// section 11 documents the decoder charges but never stated that
/// `encode_with_limits`/`encode` refuse what the same-profile decoder
/// refuses on `max_decoded_bytes`. The new section-11 sentence states
/// the encode-side refusal, scoped to the charged slots; the slot
/// enumeration in the preceding sentence names every charged slot,
/// including the constraint-enum-item `String` slot
/// (CAND-R2-INF-DEC-03-R3-F1-R1-F1, row 1234). Flattened assertions, so
/// the pin is on the words, not the
/// line breaks (row 1315: a raw `spec.contains` on a wrap-sensitive
/// fragment is evadable). The assertions run on the section-11 slice only
/// (heading "## 11. Limits" to the next "\n## 12."), so the pin fails if
/// the sentence leaves section 11 even if the words survive elsewhere in
/// the spec (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1, row 1321).
/// Row 1326 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2, LOW):
/// the scope clause used to be pinned by its own independent `contains`
/// check, so deleting it from the sentence and restating it anywhere else
/// in section 11 kept the gate green while section 11 carried an unscoped
/// (overclaiming) refusal sentence. The pin is now the whole sentence as
/// one flattened fragment, exactly once (see
/// `assert_encode_side_refusal_pin`); the carve-out adjacency assertion
/// below is untouched -- it guards a different property (the carve-out's
/// position, not the scope clause).
/// The node-arena caveat is pinned the same way
/// (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3, row 1323): the
/// `max_decoded_bytes` sentence must state the bound is the ceiling plus
/// the node arena, so a peer reading only section 11 does not underestimate
/// the memory bound. The caveat is a separate sentence, not an
/// insertion into the cap sentence: review round 1 showed appending "plus
/// the node arena" inside "caps the bytes ... charged per use" reads as the
/// arena being inside the cap and charged, which is false -- the arena is
/// allocated after the budget check (`decode_validated`, src/decode.rs:94-96)
/// and bounded by `max_nodes` alone. The bound clause was qualified by the
/// open carve-out (review round 2, F1) while the slot was uncharged; row
/// 1234 charged it, so the clause is now absolute. The gate slices the cap
/// sentence
/// and asserts it contains no "arena" (review round 2, F3: a literal
/// negative pin admitted other placements), and pins the separation clause
/// immediately after the cap sentence.
/// Row 1349 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R3-F3, LOW):
/// the caveat used to give the arena only as "`max_nodes` entries", so a
/// peer could not compute the bound in bytes; the sentence now states the
/// per-entry `size_of::<Inode>()` (104 B on 64-bit, architecture-dependent).
/// The rationale above said "overestimate"; adding the arena enlarges the
/// bound, so the reader without the caveat underestimates the memory bound.
/// Row 1333 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2-R1-F1, LOW):
/// the carve-out adjacency fragment used to start at "the `String` slot
/// ...", so flipping the carve-out sentence to "One slot is now charged:"
/// kept the gate green while section 11 claimed a charge both
/// implementations omitted (src/decode.rs:330-342 and src/canonical.rs:1615-1621
/// charged enum-item text, not the `String` slot). The fragment then
/// started at "One slot is not yet charged:", so the negation was pinned
/// with the adjacency. Row 1234 charged the slot and removed the
/// carve-out: the adjacency fragment now starts at the enumeration
/// sentence's tail, so deleting the slot from the enumeration fails the
/// pin. This extends the assertion the row-1326 note above calls
/// untouched (it was untouched by 1326).
/// Row 1334 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2-R1-F2, LOW):
/// the flattened pin above cannot see a blank line between the enumeration
/// sentence and the encode-claim sentence: split_whitespace().join(" ")
/// collapses it to one space, so the enumeration sentence could move into a
/// different paragraph and the pin would stay green, leaving "the charged
/// slots" without its local referent. The raw-section pin below asserts
/// the enumeration tail ("on push.") is immediately followed by the
/// encode-claim start on the same line, with no blank line between them;
/// step zero (blank-line insertion) proved the flattened pin blind, and
/// the same mutation fails against the new pin.
#[test]
fn layout_spec_states_the_encode_side_decoded_budget_refusal() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Slice section 11 only: from its heading to the next section-12 heading
    // ("## 12."). A whole-file assertion would stay green if the sentence
    // were deleted from section 11 but survived elsewhere in the spec
    // (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1, row 1321).
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_encode_side_refusal_pin(&flat);
    assert!(
        flat.contains(
            "The node arena is not part of this charge: decoded output is bounded by `max_decoded_bytes` plus the node arena (`max_nodes` entries of `size_of::<Inode>()` each, 104 B on 64-bit, so the arena bound is architecture-dependent)"
        ),
        "layout spec section 11 must state that the node arena is not part of the decoded-budget charge and decoded output is bounded by the ceiling plus the node arena (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3; row 1234 removed the uncharged-slot qualifier)"
    );
    assert_eq!(
        flat.matches(
            "The node arena is not part of this charge: decoded output is bounded by `max_decoded_bytes` plus the node arena (`max_nodes` entries of `size_of::<Inode>()` each, 104 B on 64-bit, so the arena bound is architecture-dependent)"
        )
        .count(),
        1,
        "layout spec section 11 must state the node-arena separation clause exactly once (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3)"
    );
    // The cap sentence itself must not mention the arena: any "arena" inside
    // it reads as the arena being inside the cap (review round 1, F1). A
    // literal negative pin admitted other placements (review round 2, F3),
    // so slice the flattened cap sentence -- from its sentence-start marker
    // ("`Limits` additionally bounds decoded output:") to its end marker,
    // each occurring exactly once in the section-11 slice -- and assert the
    // slice contains no "arena" in any capitalisation. This subsumes the
    // round-1 literal negative pin, which is removed. (Row 1348: the old
    // slice anchored mid-sentence at "`max_decoded_bytes` (default", so an
    // "arena" before that marker was unchecked, and the check was
    // case-sensitive; see `assert_cap_sentence_excludes_arena`.)
    assert_cap_sentence_excludes_arena(&flat);
    assert_eq!(
        flat.matches("(INF-01, R2-INF-DEC-01). The node arena is not part of this charge:")
            .count(),
        1,
        "layout spec section 11 must keep the node-arena separation clause immediately after the cap sentence, so \"this charge\" has its local referent (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3)"
    );
    assert_eq!(
        flat.matches(SLOT_ENUMERATION_ENCODE_ADJACENCY).count(),
        1,
        "layout spec section 11 must keep the slot-enumeration sentence immediately before the encode-claim sentence, so \"the charged slots\" has its local referent (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2); the fragment starts at the enumeration tail so deleting the constraint-enum-item slot from the enumeration fails the pin (row 1333, closed by row 1234); the fragment must occur exactly once, so a duplicate copy elsewhere in section 11 fails the pin (row 1335)"
    );
    // Row 1414 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2-R1-F1-R1-F1,
    // LOW), closed by row 1234: the carve-out sentence the negative pin
    // guarded is gone -- the slot is charged and named in the enumeration
    // -- so the pins below guard the closed state instead: no stale
    // not-yet-charged sentence and no stale open citation may survive in
    // section 11. (The old combination -- flipping the visible sentence to
    // "One slot is now charged:" behind a duplicate copy -- is moot: the
    // sentence it flipped no longer exists.)
    assert!(
        !flat.contains("One slot is not yet charged"),
        "layout spec section 11 must not keep the stale not-yet-charged carve-out sentence: the slot is charged (CAND-R2-INF-DEC-03-R3-F1-R1-F1; row 1234)"
    );
    assert!(
        !flat.contains("(CAND-R2-INF-DEC-03-R3-F1-R1-F1, open)"),
        "layout spec section 11 must not keep the stale open citation for the charged slot (CAND-R2-INF-DEC-03-R3-F1-R1-F1; row 1234)"
    );
    // Row 1334 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2-R1-F2, LOW):
    // the flattened pin above cannot see a blank line between the two
    // sentences, so assert on the unflattened section slice that the
    // enumeration tail ("on push.") is immediately followed by the
    // encode-claim start on the same line, with no blank line between them.
    assert!(
        section.contains(
            "on push. `encode_with_limits`/`encode`"
        ),
        "layout spec section 11 must keep the slot-enumeration sentence in the same paragraph as the encode-claim sentence, with no blank line between them, so \"the charged slots\" keeps its local referent (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2-R1-F2); a blank line between the sentences fails this pin (row 1334)"
    );
}

/// Row 1348 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R3-F2, LOW):
/// meta-test for the cap-sentence pin. The old pin sliced from the
/// mid-sentence anchor "`max_decoded_bytes` (default" and checked the slice
/// with case-sensitive `contains("arena")`, so both mutations below stayed
/// green: (a) an "arena" mention between the sentence start and the old
/// anchor, and (b) a capitalised "(Node Arena included)" inside the cap.
/// This test replays both mutations in memory, on the real spec read from
/// disk, and runs the gate's actual pin on each mutated flat, expecting it
/// to panic. With the old pin restored this test FAILS (no panic on either
/// mutation); with the pin in place it passes. (The row's literal mutation
/// (a) drops the colon after "output", which also fails the fixed pin --
/// at the start-marker exactly-once assertion, count 0 -- but the
/// marker-preserving form below is the precise control: it keeps both
/// markers exactly once, so the failure lands at the intended arena
/// assertion.)
#[test]
fn cap_sentence_pin_rejects_arena_placements() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    // (a) "arena" before the old mid-sentence anchor: the old pin sliced
    // from "`max_decoded_bytes` (default" and never saw it.
    let mutated_a = flat.replacen(
        "`Limits` additionally bounds decoded output: `max_decoded_bytes`",
        "`Limits` additionally bounds decoded output: including the node arena, `max_decoded_bytes`",
        1,
    );
    assert_ne!(
        mutated_a, flat,
        "probe setup: mutation (a) must change the flattened section 11"
    );
    // (b) Capitalised "Arena" inside the cap: the old case-sensitive
    // `contains("arena")` never saw it.
    let mutated_b = flat.replacen(
        "caps the bytes `decode_validated`",
        "caps the bytes (Node Arena included) `decode_validated`",
        1,
    );
    assert_ne!(
        mutated_b, flat,
        "probe setup: mutation (b) must change the flattened section 11"
    );
    for (label, mutated) in [
        ("arena before the old anchor", mutated_a),
        ("capitalised Arena inside the cap", mutated_b),
    ] {
        let previous_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let outcome = std::panic::catch_unwind(|| assert_cap_sentence_excludes_arena(&mutated));
        std::panic::set_hook(previous_hook);
        assert!(outcome.is_err(), "cap-sentence pin must fail on {label}");
    }
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2 (LOW, row 1326),
/// reworked by row 1399 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F2,
/// LOW): meta-test for the whole-sentence refusal pin. The row-1321 reviewer
/// proved the old pin blind by detachment: delete the scope clause from
/// the normative sentence and restate it anywhere else in section 11, and
/// both old independent `contains` checks stay green. This test replays
/// that mutation in memory, on the real spec read from disk: the section-11
/// slice is flattened, the scope clause is deleted from the sentence -- the
/// mutation is built from fixed literals taken from the live spec (the scope
/// clause with its context), NOT from `ENCODE_SIDE_REFUSAL_SENTENCE`, so
/// trimming the const cannot change what the mutation removes -- and the
/// scope clause is restated as its own sentence at the end of section 11.
/// The test asserts the detachment actually happened -- the scope clause is
/// absent from the mutated slice BEFORE the restatement is appended -- and
/// the mutated section is rebuilt into a synthetic spec and re-sliced with
/// the same `section_11` helper the gate uses. The test asserts the mutation
/// is exactly the detachment case -- the refusal fragment and the scope
/// clause are both still present, so the old pin would stay green -- and
/// then runs the gate's actual pin on the mutated slice, expecting it to
/// panic: the whole-sentence fragment is absent. With the old pin restored
/// this test FAILS (no panic); with the pin in place it passes. Under a
/// const trimmed to the colon prefix the prefix survives this minimal
/// deletion, so the pin stays green and this test FAILS (no panic) -- the
/// trim is caught.
#[test]
#[should_panic(expected = "must state the encode-side refusal as one sentence")]
fn layout_spec_encode_side_refusal_pin_rejects_detached_scope_clause() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    // Fixed literals taken from the live spec (section 11, flattened): the
    // scope clause with its context -- the colon that opens it and the
    // trailing clause it is attached to. Deliberately NOT
    // `ENCODE_SIDE_REFUSAL_SENTENCE`: the mutation must not be derived from
    // the value under test (row 1399), or trimming the const changes what
    // the mutation removes and the test passes vacuously.
    let scope_clause_context =
        ": the encode side charges the same decoded budget over the charged slots (`check_prepared_decoded_budget`, CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image";
    let restated = "The encode side charges the same decoded budget over the charged slots.";
    let mutated_flat = flat.replacen(scope_clause_context, ": so an image", 1);
    assert_ne!(
        mutated_flat, flat,
        "the mutation must remove the scope clause from the section-11 slice"
    );
    // The detachment must actually have happened: the scope clause is absent
    // from the mutated slice BEFORE the restatement is appended. Without
    // this, a mutation that left the clause in place would still reach the
    // pin and the test would pass without ever detaching anything.
    assert!(
        !mutated_flat.contains(scope_clause_context),
        "the mutated slice must not carry the scope clause before the restatement"
    );
    let mutated_flat = format!("{mutated_flat} {restated}");
    assert!(
        mutated_flat.contains(restated),
        "the mutated slice must restate the scope clause in section 11"
    );
    // Rebuild a synthetic spec carrying the mutated section 11, and slice
    // it with the same helper the gate uses.
    let mutated_spec = format!("# Layout\n\n## 11. Limits\n\n{mutated_flat}\n\n## 12. Next\n");
    let mutated_section = section_11(&mutated_spec);
    let mutated = mutated_section
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // The old pin stays green on this mutation: both old fragments survive
    // the detachment, which is exactly the defect the row records.
    assert!(
        mutated.contains(
            "`encode_with_limits`/`encode` refuse what the same-profile decoder refuses on `max_decoded_bytes`"
        ),
        "the mutated slice must still contain the refusal fragment (old pin stays green)"
    );
    assert!(
        mutated.contains("charges the same decoded budget over the charged slots"),
        "the mutated slice must still contain the scope clause (old pin stays green)"
    );
    // The gate's pin must fail: the whole-sentence fragment is absent.
    assert_encode_side_refusal_pin(&mutated);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F2 (LOW, row 1399):
/// minimal-F2 meta-test for the whole-sentence refusal pin -- the missing
/// test the row 1326 formal review (finding 2) calls for. It deletes ONLY
/// the scope clause from the live sentence (keeping the colon and the
/// trailing `so an image...` clause) and restates the scope clause verbatim
/// as its own sentence at the end of section 11. The mutation is built from
/// fixed literals taken from the live spec, not from
/// `ENCODE_SIDE_REFUSAL_SENTENCE`. This is the trim detector: under a const
/// trimmed to the colon prefix (the refusal fragment plus the colon) the
/// prefix survives the deletion -- the mutated sentence still opens with
/// it -- so the pin stays green and this test FAILS (no panic), while under
/// the live const the whole-sentence fragment is absent and the pin panics.
/// The test asserts the scope clause is absent before the restatement, and
/// that the colon prefix survives the deletion (the mechanism that catches
/// the trim).
#[test]
#[should_panic(expected = "must state the encode-side refusal as one sentence")]
fn layout_spec_encode_side_refusal_pin_rejects_scope_clause_deleted_and_restated() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    // Fixed literals taken from the live spec (section 11, flattened), the
    // same scope-clause context the reworked detachment test uses: the
    // mutation must not be derived from the value under test (row 1399).
    let scope_clause_context =
        ": the encode side charges the same decoded budget over the charged slots (`check_prepared_decoded_budget`, CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image";
    let scope_clause_restated =
        "The encode side charges the same decoded budget over the charged slots (`check_prepared_decoded_budget`, CAND-R2-INF-ENC-02-R3-MIRROR-01).";
    let mutated_flat = flat.replacen(scope_clause_context, ": so an image", 1);
    assert_ne!(
        mutated_flat, flat,
        "the mutation must delete the scope clause from the section-11 slice"
    );
    assert!(
        !mutated_flat.contains(scope_clause_context),
        "the mutated slice must not carry the scope clause before the restatement"
    );
    // The trim detector: the colon prefix survives the deletion, so under a
    // const trimmed to that prefix the pin would stay green.
    assert!(
        mutated_flat.contains(
            "`encode_with_limits`/`encode` refuse what the same-profile decoder refuses on `max_decoded_bytes`:"
        ),
        "the mutated slice must keep the colon prefix (the trim detector)"
    );
    let mutated_flat = format!("{mutated_flat} {scope_clause_restated}");
    assert!(
        mutated_flat.contains(scope_clause_restated),
        "the mutated slice must restate the scope clause in section 11"
    );
    // Rebuild a synthetic spec carrying the mutated section 11, and slice
    // it with the same helper the gate uses.
    let mutated_spec = format!("# Layout\n\n## 11. Limits\n\n{mutated_flat}\n\n## 12. Next\n");
    let mutated_section = section_11(&mutated_spec);
    let mutated = mutated_section
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // The old pin stays green on this mutation: both old fragments survive
    // the detachment.
    assert!(
        mutated.contains(
            "`encode_with_limits`/`encode` refuse what the same-profile decoder refuses on `max_decoded_bytes`"
        ),
        "the mutated slice must still contain the refusal fragment (old pin stays green)"
    );
    assert!(
        mutated.contains("charges the same decoded budget over the charged slots"),
        "the mutated slice must still contain the scope clause (old pin stays green)"
    );
    // The gate's pin must fail: the whole-sentence fragment is absent.
    assert_encode_side_refusal_pin(&mutated);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F2 (LOW, row 1399):
/// pin the first and last tokens of `ENCODE_SIDE_REFUSAL_SENTENCE` so a
/// prefix/suffix trim of the const fails loudly. The minimal-F2 meta-test
/// catches the colon-prefix trim, but a trim to any other contiguous span
/// (a suffix, or a middle span that drops both ends) would keep the colon
/// prefix intact and would not be caught there; any contiguous trim changes
/// the first token, the last token, or both. These literals are the live
/// sentence's opening and closing tokens, taken from the live spec, and
/// must move with the const if the sentence legitimately changes.
#[test]
fn layout_spec_encode_side_refusal_sentence_pins_first_and_last_tokens() {
    assert!(
        ENCODE_SIDE_REFUSAL_SENTENCE.starts_with("`encode_with_limits`"),
        "the refusal sentence must open with the encode-side token (row 1399: a prefix trim must fail)"
    );
    assert!(
        ENCODE_SIDE_REFUSAL_SENTENCE.ends_with("same `limits`."),
        "the refusal sentence must close with the decode-side token (row 1399: a suffix trim must fail)"
    );
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F1 (LOW, row 1398):
/// meta-test for the refusal-fragment uniqueness pin. The row-1326 formal
/// review (finding 1) proved the whole-sentence pin dropped the old
/// fragment-uniqueness invariant: `count(S) == 1` does not bound `count(F)`
/// for the refusal fragment F contained in the sentence S, so appending a
/// second sentence carrying the exact fragment kept the whole-sentence pin
/// green while section 11 carried an unscoped (overclaiming) refusal
/// sentence -- precisely the row-1321/F2 harm. This test replays that
/// mutation in memory, on the real spec read from disk: the section-11
/// slice is flattened, the unscoped refusal sentence (fragment plus a
/// period tail) is appended at the end of section 11, and the mutated
/// section is rebuilt into a synthetic spec and re-sliced with the same
/// `section_11` helper the gate uses. The test asserts the mutation is
/// exactly the duplication case -- the whole sentence still occurs once,
/// so the old pin stays green, while the fragment occurs twice -- and then
/// runs the gate's actual pin on the mutated slice, expecting it to panic
/// on the second assertion (the fragment count). With the fragment assert
/// removed this test FAILS (no panic); with the pin in place it passes.
#[test]
#[should_panic(expected = "must state the encode-side refusal exactly once")]
fn layout_spec_encode_side_refusal_pin_rejects_duplicate_refusal_fragment() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    let unscoped =
        "`encode_with_limits`/`encode` refuse what the same-profile decoder refuses on `max_decoded_bytes`.";
    let mutated_flat = format!("{flat} {unscoped}");
    // Rebuild a synthetic spec carrying the mutated section 11, and slice
    // it with the same helper the gate uses.
    let mutated_spec = format!("# Layout\n\n## 11. Limits\n\n{mutated_flat}\n\n## 12. Next\n");
    let mutated_section = section_11(&mutated_spec);
    let mutated = mutated_section
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // The old pin stays green on this mutation: the whole sentence still
    // occurs exactly once, which is exactly the defect the row records.
    assert_eq!(
        mutated.matches(ENCODE_SIDE_REFUSAL_SENTENCE).count(),
        1,
        "the mutated slice must still state the whole refusal sentence exactly once (old pin stays green)"
    );
    assert_eq!(
        mutated.matches(ENCODE_SIDE_REFUSAL_FRAGMENT).count(),
        2,
        "the mutated slice must carry the refusal fragment twice (normative sentence plus appended unscoped sentence)"
    );
    // The gate's pin must fail: the refusal fragment occurs twice.
    assert_encode_side_refusal_pin(&mutated);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F4-R1-F4-R1-F1 (LOW,
/// row 1441), re-pinned by row 1234: meta-test for the field-doc-scoped
/// slot pin. Row 1441 records that deleting the carve-out from the field
/// doc left all three row-1342 pins green with `noted below` dangling:
/// the positive pin only checked the bound sentence, the negative pin
/// only the unqualified wording, and neither checked the carve-out
/// sentence itself. Row 1234 removed the carve-out and moved the slot
/// into the enumeration: this test replays the same shape of mutation
/// against the new pin -- the slot fragment is removed from the
/// field-doc slice, as if parked elsewhere in the file, which is outside
/// the slice, so the words surviving elsewhere cannot keep the pin
/// green -- the old pins stay green, and the gate's pin must fail.
#[test]
#[should_panic(expected = "must name the constraint-enum-item `String` slot")]
fn max_decoded_bytes_field_doc_pin_rejects_detached_slot_entry() {
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let field_doc = max_decoded_bytes_field_doc(&layout);
    let flat = field_doc
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mutated_flat = flat.replacen(MAX_DECODED_BYTES_CONSTRAINT_ENUM_SLOT_FRAGMENT, "", 1);
    assert_ne!(
        mutated_flat, flat,
        "the mutation must remove the slot fragment from the field-doc slice"
    );
    // The words survive elsewhere in the file: the detached fragment parked
    // outside the field doc keeps the whole-file wording intact.
    let parked_elsewhere =
        format!("{mutated_flat} {MAX_DECODED_BYTES_CONSTRAINT_ENUM_SLOT_FRAGMENT}");
    assert!(
        parked_elsewhere.contains(MAX_DECODED_BYTES_CONSTRAINT_ENUM_SLOT_FRAGMENT),
        "the detached slot fragment survives elsewhere in the file"
    );
    // The old pins stay green on this mutation: the bound sentence is
    // untouched and no stale carve-out wording appears -- which is exactly
    // the defect the row records: the bound pin alone does not check the
    // slot entry.
    assert!(
        mutated_flat.contains(MAX_DECODED_BYTES_BOUND_FRAGMENT),
        "the mutated slice must still contain the bound fragment (old pin stays green)"
    );
    assert!(
        !mutated_flat.contains("not yet charged"),
        "the mutated slice must still lack the stale carve-out wording (old pin stays green)"
    );
    // The gate's pin must fail: the slot fragment is gone from the field doc.
    assert_max_decoded_bytes_field_doc_pin(&mutated_flat);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F1 (LOW, row 1325):
/// meta-test for the section-11 slice anchor. The reviewer proved the old
/// unanchored `spec.find("## 11. Limits")` by mutation: a fake `## 11. Limits`
/// heading in section 10 with the claim parked there, section 11 emptied,
/// and the gate stayed green. This test replays that mutation in memory: the
/// fake heading is a mid-line mention in section 10 (one of the unanchored
/// forms the row names), the claim is parked under it, and the real section 11
/// is empty -- so the slice must be the real, empty section 11 and the claim
/// must be absent. With the old unanchored find this test FAILS (the slice
/// starts at the fake heading and contains the claim).
/// Row 1397 pins the end boundary too: the slice must not contain `## 12.`
/// (with the end search regressed so the slice runs past the section-12
/// heading, this test FAILS at the end-boundary assertion).
#[test]
fn layout_spec_section_11_slice_rejects_fake_heading_before_section_11() {
    let mutated = "# Layout\n\n## 10. Encoding\n\nSee ## 11. Limits for the budget: \
        `encode_with_limits`/`encode` refuse what the same-profile decoder refuses on \
        `max_decoded_bytes` charges the same decoded budget over the charged slots.\n\n\
        ## 11. Limits\n\nThis section intentionally left empty.\n\n## 12. Next\n";
    let section = section_11(mutated);
    assert!(
        section.starts_with("## 11. Limits"),
        "the slice must start at the real section-11 heading"
    );
    assert!(
        section.contains("This section intentionally left empty."),
        "the slice must be the real section 11"
    );
    assert!(
        !section.contains("## 12."),
        "the section-11 slice must end before the section-12 heading"
    );
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !flat.contains(
            "`encode_with_limits`/`encode` refuse what the same-profile decoder refuses on `max_decoded_bytes`"
        ),
        "the section-11 slice must not contain the claim parked under the fake heading in section 10"
    );
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F1-R1-F1 (LOW, row 1394):
/// meta-test for the section-11 slice START boundary. The row-1325 anchor
/// defeats only non-line-start occurrences: a line-start fake heading still
/// wins, because `section_11` took the first line-start match. This test
/// replays F2's exploit shape in memory, on the real spec read from disk: a
/// line-start duplicate `## 11. Limits` heading at the end of section 10
/// carrying the claim, the claim deleted from the real section 11, and the
/// slot-enumeration tail moved with the claim -- the live equivalent of the
/// row-1325 carve-out sentence, which row 1234 removed ("One slot is not yet
/// charged"), and the shape that kept all ten legs of the Limits-claims gate
/// green against the old helper (pre-fix replay: variant B tuple (true, true,
/// true, true)). With the fixed helper this test PASSES (`section_11` panics
/// on the duplicate heading); with the old helper it FAILS (no panic -- the
/// slice starts at the fake heading). The claim text is the gate's actual pin
/// (`ENCODE_SIDE_REFUSAL_SENTENCE`), not a copy, and the fixture asserts its
/// own shape (exactly two exact headings, claim deleted from the real section
/// 11) so it cannot pass vacuously.
#[test]
#[should_panic(expected = "exactly one section 11")]
fn layout_spec_section_11_slice_rejects_duplicate_line_start_heading() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let claim_anchor = "`encode_with_limits`/`encode`\nrefuse what the same-profile decoder";
    assert_eq!(
        spec.matches(claim_anchor).count(),
        1,
        "fixture precondition: claim sentence start unique in the live spec"
    );
    let claim_start = spec.find(claim_anchor).expect("claim sentence start");
    let claim_end_rel = spec[claim_start..]
        .find("decodes under `decode_with` with the same `limits`.")
        .expect("claim sentence end");
    let claim_end =
        claim_start + claim_end_rel + "decodes under `decode_with` with the same `limits`.".len();
    let without_claim = format!("{}{}", &spec[..claim_start], &spec[claim_end..]);
    assert!(
        !without_claim.contains(claim_anchor),
        "fixture precondition: claim deleted from the real section 11"
    );
    // Line-start duplicate heading at the end of section 10, carrying the
    // claim with its scope and the slot-enumeration tail (the adjacency
    // context the claim needs to keep the gate green).
    let fake = format!(
        "## 11. Limits\n\nallocates a full struct or tuple on push. {}\n",
        ENCODE_SIDE_REFUSAL_SENTENCE
    );
    let mutated = without_claim.replacen(
        "\n## 11. Limits\n",
        &format!("\n{}\n## 11. Limits\n", fake),
        1,
    );
    assert_eq!(
        mutated.matches("\n## 11. Limits\n").count(),
        2,
        "fixture precondition: exactly two exact section-11 headings"
    );
    let _ = section_11(&mutated);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F1-R1-F2 (LOW, row 1395):
/// meta-test coupling the encode-side decoded-budget gate to the
/// `section_11` helper. The :4932/:4974 meta-tests exercise the helper on
/// mutated specs, but neither reads the gate source: re-inlining the old
/// unanchored find in the gate (revert the gate, keep the helper) left
/// them green, so the pin protection depended on review, not on a test.
/// This test reads `tests/doc_gate.rs` itself, slices
/// `fn layout_spec_states_the_encode_side_decoded_budget_refusal` to the
/// next top-level `fn`, and asserts the slice calls `section_11(&spec)`
/// and contains no direct find of the `## 11. Limits` heading. The slice
/// follows the `:4174` mirror-fn pattern (find the fn, slice to the next
/// `\nfn `), with the anchor strengthened to the full column-0 signature
/// after the `:865` precedent (a bare `fn name(` is satisfiable by a
/// column-0 comment); the anchor's leading `\n` is skipped with `+ 1`
/// so the end search finds the NEXT fn, the same shape as the helper's
/// `first + 1` at :4436. Only the two `.find` forms that exist in the
/// file's history or the live file are forbidden:
/// `.find("\n## 11. Limits")` (the pre-1325 gate/helper form,
/// f5e7cb9^:3924) and `.find("## 11. Limits")` (the bare form, live in
/// the sibling section-11 gates at :5279/:5316/:5665/:6481). With the old
/// unanchored find re-inlined at the gate, this test FAILS.
#[test]
fn layout_spec_encode_side_gate_source_calls_section_11() {
    let gate_source =
        fs::read_to_string(repo_path("tests/doc_gate.rs")).expect("tests/doc_gate.rs exists");
    let start = gate_source
        .find("\nfn layout_spec_states_the_encode_side_decoded_budget_refusal() {")
        .expect("the encode-side decoded-budget gate fn exists in tests/doc_gate.rs");
    let gate = &gate_source[start + 1..];
    let end = gate
        .find("\nfn ")
        .expect("a following top-level fn bounds the gate fn");
    let gate = &gate[..end];
    assert!(
        gate.contains("section_11(&spec)"),
        "the encode-side decoded-budget gate must slice section 11 through the section_11 helper, not an inline find (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F1-R1-F2, row 1395)"
    );
    assert!(
        !gate.contains(".find(\"\\n## 11. Limits\")"),
        "the encode-side decoded-budget gate must not re-inline the old newline-anchored find of the section-11 heading (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F1-R1-F2, row 1395)"
    );
    assert!(
        !gate.contains(".find(\"## 11. Limits\")"),
        "the encode-side decoded-budget gate must not use a bare unanchored find of the section-11 heading (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F1-R1-F2, row 1395)"
    );
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F2-R1-F4 (LOW, row 1336):
/// meta-test for the section-11 slice END boundary. The end search
/// (`section.find("\n## 12.")`) is newline-anchored (row 1325) but does
/// not skip fenced code blocks: a fenced "## 12." line inside section 11
/// ends the slice early, so the carve-out sentence and the encode-claim
/// sentence past the fence fall out of the slice and the gate pins them on
/// a truncated slice (or fails for a spec-edit reason, not a claim
/// reason). This test replays that shape in memory: a fenced code block
/// inside section 11 contains a literal "## 12." line, the slot sentence
/// and the refusal sentence follow the fence, and the real
/// "## 12." heading comes after them. With the old end search this test
/// FAILS (the slice ends at the fenced line and contains neither
/// sentence); with the fence-skipping search it passes. The no-section-12
/// case is NOT covered here -- rows 1397/1401 own it.
#[test]
fn layout_spec_section_11_slice_skips_fenced_section_12_heading() {
    let spec = format!(
        "# Layout\n\n## 11. Limits\n\n```\n## 12. Fake inside fence\n```\n\nThe `String` slot of each constraint enum item is charged. {ENCODE_SIDE_REFUSAL_SENTENCE}\n\n## 12. Next\n\nUnrelated.\n"
    );
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains(
            "The `String` slot of each constraint enum item is charged."
        ),
        "the section-11 slice must include the slot sentence past the fenced 12-heading line (row 1336)"
    );
    assert_encode_side_refusal_pin(&flat);
    assert!(
        !section.contains("Unrelated."),
        "the section-11 slice must end at the real section-12 heading (row 1336)"
    );
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F3 (LOW, row 1327):
/// meta-test for the section-11 slicing itself. The row-1321 reviewer
/// (finding F3) proved the slicing unpinned: replacing the end boundary
/// with `unwrap_or(section.len())` (or dropping the slice) leaves the
/// gate's three assertions passing, so a future edit that breaks the
/// slice bounds is invisible to the suite. This test feeds synthetic
/// specs to the `section_11` helper directly: the normative sentence
/// only in section 12 must NOT reach the slice (case 1), and the same
/// sentence in section 11 MUST (case 2, via the gate's actual pin).
/// With the slicing dropped this test FAILS (the section-12-only
/// sentence leaks into the slice); the `unwrap_or(section.len())`
/// variant named above does NOT fail this test -- both synthetic specs
/// carry a `## 12.` heading, so the fallback never fires (row 1401
/// pins that case separately in
/// `layout_spec_section_11_requires_a_section_12_bound`); with the
/// slicing intact it passes.
/// The extraction half of the row's minimal fix was already done by row
/// 1325 (the `section_11` helper); this test is the missing half. It
/// does NOT add the row-1397 end-boundary assertion to the 1325
/// meta-test -- that is a different, smaller assertion in a different
/// test, filed separately.
#[test]
fn layout_spec_section_11_slice_excludes_sentence_only_in_section_12() {
    // Case 1: the normative sentence lives ONLY in section 12. The
    // section-11 slice must not contain it.
    let only_in_12 = format!(
        "# Layout\n\n## 11. Limits\n\nThis section intentionally left empty.\n\n## 12. Next\n\n{ENCODE_SIDE_REFUSAL_SENTENCE}\n"
    );
    let section = section_11(&only_in_12);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !flat.contains(ENCODE_SIDE_REFUSAL_SENTENCE),
        "the section-11 slice must not contain the refusal sentence when it appears only in section 12 (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F3)"
    );
    // Case 2: the same sentence in section 11. The slice must contain
    // it, and the gate's actual pin must pass on it.
    let in_11 = format!(
        "# Layout\n\n## 11. Limits\n\n{ENCODE_SIDE_REFUSAL_SENTENCE}\n\n## 12. Next\n\nUnrelated.\n"
    );
    let section = section_11(&in_11);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_encode_side_refusal_pin(&flat);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F3-R1-F1 (LOW, row 1401):
/// the missing-section-12 case the row-1327 test does not pin. Both
/// synthetic specs in
/// `layout_spec_section_11_slice_excludes_sentence_only_in_section_12`
/// carry a `## 12.` heading, so the end-boundary fallback never fires
/// there: replacing it with `unwrap_or(section.len())` leaves that test
/// green. This test feeds a synthetic spec whose section 11 carries the
/// normative sentence and which has NO section 12 heading at all, so the
/// helper must panic fail-closed ("a section 12 bounds section 11").
/// It catches both the `unwrap_or(section.len())` mutant (no panic) and
/// the dropped-slice variant (no panic, the whole tail is returned).
#[test]
#[should_panic(expected = "a section 12 bounds section 11")]
fn layout_spec_section_11_requires_a_section_12_bound() {
    let no_bound = format!("# Layout\n\n## 11. Limits\n\n{ENCODE_SIDE_REFUSAL_SENTENCE}\n");
    section_11(&no_bound);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F6 (LOW, row 1344):
/// cross-location pin for the encode-side refusal tail. The row's premise
/// is dead: the field-doc sentence and the section-11 sentence are NOT
/// identical, and must not be made identical. The boundedness sentence
/// differs deliberately (row 1441 made the field doc direction-free --
/// "this ceiling" and the locally named slot -- while the spec says
/// "noted below" and "`max_decoded_bytes`", and the field doc's trailing
/// "never by a multiple of the input size" clause has no spec counterpart),
/// and the encode sentence's encoder-name lists differ deliberately (the
/// field doc names all five entry points per row 1340; the spec names the
/// two canonical ones). A literal-identity pin would fail on the live tree
/// and unifying the wording would trip the row-1441 pins. What survives
/// is the substance agreement: the tail from "refuse what..." to the
/// sentence end is identical in both locations, and it is the tail that
/// carries the charged-slots parenthetical and the scoped default
/// `EncodeOpts` clause. The independent pins do NOT cover that agreement
/// as one sentence in the field doc: they pin three fragments (the
/// five-name refusal head, the charged-slots clause, the scope tail
/// clause), so splitting the field-doc sentence in two -- or parking its
/// scope clause elsewhere in the field doc -- keeps every existing pin
/// green (step zero: colon-to-period detachment, doc_gate still 71/71).
/// The spec side is protected against exactly this detachment (row 1326
/// whole-sentence pin); the field-doc side was not. This pin compares the
/// live tails with each other, so a reword in either location alone fails
/// it. The boundedness sentence gets no cross pin: its differences are
/// deliberate wording, not shared substance, and the carve-out sentence
/// is already pinned whole in both locations, so an identity assertion
/// there would be vacuous.
const ENCODE_REFUSAL_TAIL_MARKER: &str =
    "refuse what the same-profile decoder refuses on `max_decoded_bytes`";

/// Slice the encode-side refusal tail out of a flattened slice: from the
/// marker to the first period after it, which ends the sentence. The tail
/// contains no other period (verified live on main@eed55f8), so the first
/// period is the sentence end; the marker must occur exactly once, so a
/// duplicated refusal sentence fails closed instead of slicing
/// ambiguously. The marker deliberately has no trailing colon: the
/// detached (period-terminated) refusal still contains it, so the pin
/// fails at the tail-equality assertion below, not at the slice.
fn encode_refusal_tail(flat: &str) -> &str {
    assert_eq!(
        flat.matches(ENCODE_REFUSAL_TAIL_MARKER).count(),
        1,
        "the encode-side refusal marker must occur exactly once in the slice"
    );
    let start = flat
        .find(ENCODE_REFUSAL_TAIL_MARKER)
        .expect("the encode-side refusal marker occurs in the slice");
    let rest = &flat[start..];
    let end = rest
        .find('.')
        .expect("the encode-side refusal sentence ends with a period")
        + 1;
    &rest[..end]
}

/// Assert the encode-side refusal tail agrees between the
/// `Limits::max_decoded_bytes` field doc and layout spec section 11, as
/// one sentence. The encoder-name lists are excluded by design: the field
/// doc names all five entry points, the spec names the two canonical ones.
/// The tails -- the refusal substance, the charged-slots parenthetical
/// (`check_prepared_decoded_budget`), and the scoped default-`EncodeOpts`
/// clause -- must be identical.
fn assert_encode_refusal_tail_agrees(field_flat: &str, spec_flat: &str) {
    let field_tail = encode_refusal_tail(field_flat);
    let spec_tail = encode_refusal_tail(spec_flat);
    assert_eq!(
        field_tail, spec_tail,
        "Limits::max_decoded_bytes field doc and layout spec section 11 must state the same encode-side refusal tail as one sentence (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F6; row 1344): the encoder-name lists deliberately differ (five entry points in the field doc, two canonical ones in the spec), but the tail -- the refusal substance, the charged-slots parenthetical, and the scoped default EncodeOpts clause -- must agree"
    );
}

#[test]
fn max_decoded_bytes_field_doc_encode_refusal_tail_matches_spec_section_11() {
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let field_doc = max_decoded_bytes_field_doc(&layout);
    let field_flat = field_doc
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let spec_flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_encode_refusal_tail_agrees(&field_flat, &spec_flat);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F4-R1-F6 (LOW, row 1344):
/// meta-test for the cross-location tail pin. The field-doc encode
/// sentence was pinned only as three independent fragments (the five-name
/// refusal head, the charged-slots clause, the scope tail clause), so
/// detaching the scope clause -- closing the refusal with a period and
/// restating the charged-slots + scope clauses as a separate fragment --
/// kept every existing pin green (step zero on the old tree: the
/// colon-to-period detachment left doc_gate 71/71). This test replays
/// that detachment in memory: the mutated field-doc slice still contains
/// all three old fragments, and the gate's pin must fail on it. With the
/// pin removed this test FAILS (no panic); with the pin in place it
/// passes.
#[test]
#[should_panic(expected = "must state the same encode-side refusal tail")]
fn max_decoded_bytes_field_doc_encode_refusal_tail_pin_rejects_detached_scope_clause() {
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let field_doc = max_decoded_bytes_field_doc(&layout);
    let flat = field_doc
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let spec_flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    // The live tail, as one sentence, and its detached replacement: the
    // refusal closed with a period, the charged-slots + scope clauses
    // restated as a separate fragment at the end of the slice.
    let live_tail = encode_refusal_tail(&flat);
    let unscoped = "refuse what the same-profile decoder refuses on `max_decoded_bytes`.";
    let restated = "the encode side charges the same decoded budget over the charged slots (`check_prepared_decoded_budget`, CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image the encoder returns under the default `EncodeOpts` (`mark_canonical: true`) decodes under `decode_with` with the same `limits`.";
    let detached = flat.replacen(live_tail, unscoped, 1);
    assert_ne!(
        detached, flat,
        "the mutation must replace the normative tail in the field-doc slice"
    );
    let mutated_flat = format!("{detached} {restated}");
    assert!(
        !mutated_flat.contains(live_tail),
        "the mutated slice must no longer carry the one-sentence tail"
    );
    // The old pins stay green on this mutation: the five-name refusal head,
    // the charged-slots clause, and the scope tail clause all survive the
    // detachment -- which is exactly the defect the row records.
    assert!(
        mutated_flat.contains(
            "`encode_with_limits`/`encode`/`encode_into_with_limits`/`encode_into_with`/`encode_into` refuse what the same-profile decoder refuses on `max_decoded_bytes`"
        ),
        "the mutated slice must still contain the refusal head (old pin stays green)"
    );
    assert!(
        mutated_flat
            .contains("the encode side charges the same decoded budget over the charged slots"),
        "the mutated slice must still contain the charged-slots clause (old pin stays green)"
    );
    assert!(
        mutated_flat.contains("so an image the encoder returns under the default `EncodeOpts` (`mark_canonical: true`) decodes under `decode_with` with the same `limits`"),
        "the mutated slice must still contain the scope tail clause (old pin stays green)"
    );
    // The gate's pin must fail: the field-doc tail no longer matches the
    // section-11 tail as one sentence.
    assert_encode_refusal_tail_agrees(&mutated_flat, &spec_flat);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F2-R1-F3 (LOW, row 1400):
/// meta-test for the field-doc whole-sentence refusal pin. The
/// `Limits::max_decoded_bytes` field doc's refusal sentence was pinned only
/// as two independent fragments (the five-name refusal head, the
/// charged-slots clause), so detaching the scope clause -- deleting it from
/// the sentence and restating it elsewhere in the field doc -- kept both
/// old `contains` checks green. This test replays that detachment in
/// memory, on the real field-doc slice read from disk: the scope clause is
/// deleted from the sentence -- the mutation is built from fixed literals
/// taken from the live field doc (the scope clause with its context), NOT
/// from `ENCODE_SIDE_REFUSAL_SENTENCE_FIELD_DOC`, so trimming the const
/// cannot change what the mutation removes -- and the scope clause is
/// restated as its own sentence at the end of the slice. The restatement
/// keeps the clause's exact lowercase wording ("Note that the encode side
/// charges ..."): the old scope check is case-sensitive and includes the
/// leading "the", so a sentence-initial capital restatement would not keep
/// the old pin green and would not replay the detachment (probe1400,
/// case C). The test asserts the detachment actually happened -- the scope
/// clause is absent from the mutated slice BEFORE the restatement is
/// appended -- and the mutated slice still contains both old fragments, so
/// the old pin would stay green -- and then runs the gate's actual pin on
/// the mutated slice, expecting it to panic: the whole-sentence fragment
/// is absent. With the old pin restored this test FAILS (no panic); with
/// the pin in place it passes.
#[test]
#[should_panic(expected = "must state the encode-side refusal as one sentence")]
fn max_decoded_bytes_field_doc_encode_refusal_pin_rejects_detached_scope_clause() {
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let field_doc = max_decoded_bytes_field_doc(&layout);
    let flat = field_doc
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // Fixed literals taken from the live field doc (flattened): the scope
    // clause with its context -- the colon that opens it and the trailing
    // clause it is attached to. Deliberately NOT
    // `ENCODE_SIDE_REFUSAL_SENTENCE_FIELD_DOC`: the mutation must not be
    // derived from the value under test (row 1399), or trimming the const
    // changes what the mutation removes and the test passes vacuously.
    let scope_clause_context =
        ": the encode side charges the same decoded budget over the charged slots (`check_prepared_decoded_budget`, CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image";
    let restated =
        "Note that the encode side charges the same decoded budget over the charged slots.";
    let mutated_flat = flat.replacen(scope_clause_context, ": so an image", 1);
    assert_ne!(
        mutated_flat, flat,
        "the mutation must remove the scope clause from the field-doc slice"
    );
    // The detachment must actually have happened: the scope clause is absent
    // from the mutated slice BEFORE the restatement is appended. Without
    // this, a mutation that left the clause in place would still reach the
    // pin and the test would pass without ever detaching anything.
    assert!(
        !mutated_flat
            .contains("the encode side charges the same decoded budget over the charged slots"),
        "the mutated slice must not carry the scope clause before the restatement"
    );
    let mutated_flat = format!("{mutated_flat} {restated}");
    assert!(
        mutated_flat.contains(restated),
        "the mutated slice must restate the scope clause in the field doc"
    );
    // The old pin stays green on this mutation: both old fragments survive
    // the detachment, which is exactly the defect the row records.
    assert!(
        mutated_flat.contains(
            "`encode_with_limits`/`encode`/`encode_into_with_limits`/`encode_into_with`/`encode_into` refuse what the same-profile decoder refuses on `max_decoded_bytes`"
        ),
        "the mutated slice must still contain the refusal fragment (old pin stays green)"
    );
    assert!(
        mutated_flat
            .contains("the encode side charges the same decoded budget over the charged slots"),
        "the mutated slice must still contain the scope clause (old pin stays green)"
    );
    // The gate's pin must fail: the whole-sentence fragment is absent.
    assert_encode_side_refusal_pin_for(
        &mutated_flat,
        ENCODE_SIDE_REFUSAL_SENTENCE_FIELD_DOC,
        ENCODE_SIDE_REFUSAL_FRAGMENT_FIELD_DOC,
        "Limits::max_decoded_bytes field doc",
    );
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F1 (LOW, row 1403):
/// meta-test for the section-11 charged-slot phrase pin. The loop in
/// `decoded_budget_docs_enumerate_every_charged_slot` was inline, so no
/// test asserted it used the section-11 slice: moving one phrase out of
/// section 11 (into section 12) kept the full suite green, because the
/// old whole-file pin still found all seven phrases -- the exact
/// regression row 1329 fixed. This test replays that move in memory, on
/// the real spec read from disk: one phrase is deleted from section 11
/// and restated just under the section-12 heading. The mutation is built
/// from fixed literals taken from the live spec (the moved phrase and the
/// section-12 heading), NOT from `CHARGED_SLOT_PHRASES`, so trimming the
/// const cannot change what the mutation removes (row 1399). The test
/// asserts the move actually happened -- the phrase is absent from the
/// mutated section-11 slice BEFORE the pin runs, while the mutated spec
/// as a whole still carries it (the old whole-file pin stays green) and
/// the other six phrases survive in the slice -- and then runs the gate's
/// actual pin on the mutated slice, expecting it to panic: the moved
/// phrase is absent. With the pin reverted to the whole file this test
/// FAILS (no panic); with the pin in place it passes.
#[test]
#[should_panic(expected = "layout spec section 11 must state")]
fn decoded_budget_docs_charged_slot_phrases_pin_rejects_section_12_mutation() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Fixed literal taken from the live spec section 11. Deliberately NOT
    // `CHARGED_SLOT_PHRASES[2]`: the mutation must not be derived from the
    // value under test (row 1399), or trimming the const changes what the
    // mutation removes and the test passes vacuously. This phrase occurs
    // exactly once in the whole spec, inside section 11, on one raw line,
    // so the removal below takes it out of section 11 and nowhere else.
    let moved = "one `NodeId` per array child";
    let removed = spec.replacen(moved, "", 1);
    assert_ne!(
        removed, spec,
        "the mutation must remove the moved phrase from the layout spec"
    );
    let restated = format!("## 12. What a valid image guarantees\n\n{moved}\n");
    let mutated_spec = removed.replacen("## 12. What a valid image guarantees\n", &restated, 1);
    assert_ne!(
        mutated_spec, removed,
        "the mutation must restate the moved phrase in section 12"
    );
    let section = section_11(&mutated_spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    // The move must actually have happened: the phrase is absent from the
    // mutated section-11 slice BEFORE the pin runs. Without this, a
    // mutation that left the phrase in place would still reach the pin
    // and the test would pass without ever moving anything.
    assert!(
        !flat.contains(moved),
        "the mutated section-11 slice must not carry the moved phrase before the pin runs"
    );
    // The move, not a deletion: the mutated spec as a whole still carries
    // the phrase (it now lives in section 12), so the old whole-file pin
    // would stay green on this mutation -- which is exactly the defect
    // the row records.
    let whole_flat = mutated_spec
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        whole_flat.contains(moved),
        "the mutated spec must still carry the moved phrase in section 12"
    );
    // The mutation is surgical: the other six phrases survive in the
    // mutated section-11 slice (fixed literals, not the const -- row 1399).
    assert!(
        flat.contains("one `(u64, Vec<u8>)` tuple per extension"),
        "the mutated section-11 slice must still contain the extension phrase"
    );
    assert!(
        flat.contains("one `(String, NodeId)` tuple per table or schema-table field"),
        "the mutated section-11 slice must still contain the table-field phrase"
    );
    assert!(
        flat.contains("one `InterpPart` per Interpolate part"),
        "the mutated section-11 slice must still contain the Interpolate phrase"
    );
    assert!(
        flat.contains("one `String` slot per type-enum member per referencing `SchemaField`"),
        "the mutated section-11 slice must still contain the type-enum phrase"
    );
    assert!(
        flat.contains("one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding"),
        "the mutated section-11 slice must still contain the binding phrase"
    );
    assert!(
        flat.contains("the `String` slot of each constraint enum item"),
        "the mutated section-11 slice must still contain the constraint-enum phrase"
    );
    // The gate's pin must fail: the moved phrase is absent from the
    // section-11 slice.
    assert_charged_slot_phrases(&flat);
}

/// The seven charged-slot phrases in SPEC order, as fixed literals
/// (NOT `CHARGED_SLOT_PHRASES`: the assertions below must not be
/// derived from the value under test -- row 1399). Used by the
/// row-1405 meta-tests to prove the old placement-free pin stays green
/// on the exploit mutation.
const CHARGED_SLOT_PHRASES_SPEC_ORDER: [&str; 7] = [
    "one `(u64, Vec<u8>)` tuple per extension",
    "one `(String, NodeId)` tuple per table or schema-table field",
    "one `NodeId` per array child",
    "one `InterpPart` per Interpolate part",
    "the `String` slot of each constraint enum item",
    "one `String` slot per type-enum member per referencing `SchemaField`",
    "one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding",
];

/// Assert every one of the seven phrases (fixed literals, spec order)
/// is present in `flat`. Called by the row-1405 meta-tests on the
/// mutated section-11 flat and on the mutated whole-spec flat: the old
/// contains-only pin would PASS on the mutation, which is exactly the
/// defect the row records.
fn assert_all_seven_phrases_present(flat: &str, where_label: &str) {
    for phrase in CHARGED_SLOT_PHRASES_SPEC_ORDER {
        assert!(
            flat.contains(phrase),
            "the mutated {where_label} must still carry the phrase {phrase} (the old contains-only pin would stay green)"
        );
    }
}

/// Build the row-1405 exploit mutation: delete the seven-phrase
/// enumeration run from the real section-11 paragraph and restate it
/// (as `restated`, already wrapped as an HTML comment or fenced example)
/// at the top of section 11. The deletion anchors are fixed literals
/// taken from the live spec (row 1399), NOT `CHARGED_SLOT_PHRASES` or
/// `CHARGED_SLOT_ENUMERATION`: trimming a const must not change what
/// the mutation removes. The run spans the raw spec from the extension
/// phrase to the binding phrase (spec :1087-1091); the preamble ("On
/// top of the payload bytes ... per provenance entry,") and the
/// per-binding parenthetical stay in the paragraph, so the contiguous
/// fragment is broken at both ends.
fn mutate_charged_slot_enumeration_to_restatement(spec: &str, restated: &str) -> String {
    let start_anchor = "one `(u64, Vec<u8>)` tuple per extension";
    let end_anchor = "one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding";
    let start = spec
        .find(start_anchor)
        .expect("the extension phrase must occur in the live spec");
    let end = spec
        .find(end_anchor)
        .expect("the binding phrase must occur in the live spec")
        + end_anchor.len();
    assert!(
        start < end,
        "the enumeration run must span from the extension phrase to the binding phrase"
    );
    let removed = format!("{}{}", &spec[..start], &spec[end..]);
    assert_ne!(
        removed, spec,
        "the mutation must delete the enumeration run from the layout spec"
    );
    let mutated = removed.replacen(
        "## 11. Limits\n",
        &format!("## 11. Limits\n\n{restated}\n"),
        1,
    );
    assert_ne!(
        mutated, removed,
        "the mutation must restate the enumeration at the top of section 11"
    );
    mutated
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F3 (LOW, row
/// 1405): the seven charged-slot phrases were pinned by placement-free
/// `contains` only, so deleting the enumeration clause from section 11
/// and restating it as an HTML comment elsewhere in section 11 kept the
/// gate green (flattening keeps comment text). This meta-test replays
/// that exploit against the gate's actual pin: the enumeration is
/// deleted from the real paragraph and restated as an HTML comment at
/// the top of section 11. The test asserts the move actually happened
/// -- all seven phrases survive in the mutated section-11 slice (so
/// the old contains-only pin would stay green) and in the mutated spec
/// as a whole, while the preamble-to-first-phrase junction survives
/// nowhere in the slice -- and then runs the gate's actual pin on the
/// mutated slice, expecting it to panic: the contiguous enumeration is
/// gone. With the pin reverted to contains-only this test FAILS (no
/// panic); with the pin in place it passes.
#[test]
#[should_panic(expected = "must state the charged slots as one contiguous enumeration")]
fn decoded_budget_docs_charged_slot_enumeration_pin_rejects_html_comment_restatement() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Fixed literal: the seven phrases in SPEC order, flattened, exactly
    // as they run in the live paragraph -- NOT derived from
    // `CHARGED_SLOT_PHRASES` (row 1399) or `CHARGED_SLOT_ENUMERATION`.
    let restated = "<!-- one `(u64, Vec<u8>)` tuple per extension, one `(String, NodeId)` tuple per table or schema-table field, one `NodeId` per array child, one `InterpPart` per Interpolate part, the `String` slot of each constraint enum item, one `String` slot per type-enum member per referencing `SchemaField`, and one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding -->";
    let mutated_spec = mutate_charged_slot_enumeration_to_restatement(&spec, restated);
    let section = section_11(&mutated_spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    // The old pin would PASS on this mutation: all seven phrases survive
    // in the section-11 slice (inside the comment).
    assert_all_seven_phrases_present(&flat, "section-11 slice");
    // The mutation is a move, not a deletion: the mutated spec as a
    // whole still carries all seven phrases.
    let whole_flat = mutated_spec
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_all_seven_phrases_present(&whole_flat, "whole spec");
    // The enumeration is broken at its head: the preamble-to-first-phrase
    // junction survives nowhere in the mutated slice BEFORE the pin runs.
    // Without this, a mutation that left the enumeration intact would
    // still reach the pin and the test would pass without ever moving
    // anything.
    assert!(
        !flat.contains("one `ProvEntry` struct per provenance entry, one `(u64, Vec<u8>)` tuple per extension"),
        "the mutated section-11 slice must not carry the intact enumeration head before the pin runs"
    );
    // The gate's pin must fail: the contiguous enumeration is gone.
    assert_charged_slot_enumeration(&flat);
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F1-R1-F5-R1-F3 (LOW, row
/// 1405): the fenced-example half of the same exploit -- the
/// enumeration clause is deleted from the real paragraph and restated
/// as a fenced example at the top of section 11. Same shape as the
/// HTML-comment meta-test above: the old contains-only pin stays green
/// (flattening keeps fence text), the gate's fragment pin must panic.
/// The fence pair is balanced, so the `section()` end search still
/// finds the real "## 12." heading outside the fence.
#[test]
#[should_panic(expected = "must state the charged slots as one contiguous enumeration")]
fn decoded_budget_docs_charged_slot_enumeration_pin_rejects_fenced_example_restatement() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    // Fixed literal: the seven phrases in SPEC order, flattened, exactly
    // as they run in the live paragraph -- NOT derived from
    // `CHARGED_SLOT_PHRASES` (row 1399) or `CHARGED_SLOT_ENUMERATION`.
    let restated = "```text\none `(u64, Vec<u8>)` tuple per extension, one `(String, NodeId)` tuple per table or schema-table field, one `NodeId` per array child, one `InterpPart` per Interpolate part, the `String` slot of each constraint enum item, one `String` slot per type-enum member per referencing `SchemaField`, and one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding\n```";
    let mutated_spec = mutate_charged_slot_enumeration_to_restatement(&spec, restated);
    let section = section_11(&mutated_spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    // The old pin would PASS on this mutation: all seven phrases survive
    // in the section-11 slice (inside the fence).
    assert_all_seven_phrases_present(&flat, "section-11 slice");
    // The mutation is a move, not a deletion: the mutated spec as a
    // whole still carries all seven phrases.
    let whole_flat = mutated_spec
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_all_seven_phrases_present(&whole_flat, "whole spec");
    // The enumeration is broken at its head: the preamble-to-first-phrase
    // junction survives nowhere in the mutated slice BEFORE the pin runs.
    assert!(
        !flat.contains("one `ProvEntry` struct per provenance entry, one `(u64, Vec<u8>)` tuple per extension"),
        "the mutated section-11 slice must not carry the intact enumeration head before the pin runs"
    );
    // The gate's pin must fail: the contiguous enumeration is gone.
    assert_charged_slot_enumeration(&flat);
}

/// CAND-R2-INF-ENC-02-R3-DOC2 (LOW, row 1308): layout.md section 11 used to
/// state unconditionally that a module at the node ceiling whose promotion
/// would exceed it "is therefore refused at encode with `infinity/limit`
/// (kind "nodes")" and that "the validator never sees it". Both clauses
/// overreached: the post-promotion depth sweep runs before
/// `check_prepared_limits`, so a module violating both ceilings reports
/// `Error::Depth` first; and a foreign image at the ceiling IS seen by the
/// proof, whose re-encode refuses with kind "nodes" (the node analogue of the
/// Shape-B depth class, tests/dialect_version_tests.rs:845-898). The
/// cross-reference was also wrong ("(promotion, §2 step 2)"; promotion is
/// section 6 step 2). Flattened assertions, so the pin is on the words, not
/// the line breaks. The assertions run on the section-11 slice only (heading
/// "## 11. Limits" to the next "\n## 12."), so the pin fails if the sentence
/// leaves section 11 even if the words survive elsewhere in the spec.
/// CAND-R2-INF-ENC-02-R3-DOC2-R1-F1 (LOW, row 1350): the validator clause
/// pinned below was itself unconditional -- the validator refuses before
/// the node count (`DialectMismatch`, src/validate.rs:70-71; kind
/// "total bytes", src/validate.rs:74-79, before `validate_counts` at :80).
/// The pin now requires "otherwise-conforming" in the clause.
/// CAND-R2-INF-ENC-02-R3-DOC2-R1-RES2 (LOW, row 1353): the three fragment
/// pins below ("when no other ceiling is exceeded", the depth-sweep clause,
/// "(promotion, §6 step 2)") could each migrate to another section-11
/// sentence and stay green, so they are replaced by one whole-sentence pin
/// on the encode-side sentence (the "Canonicalization may add up to one
/// node ..." sentence, spec :1150-1157, flattened). The validator-clause pin
/// and the two negatives are unchanged: the clause already pins a whole
/// sentence, and the negatives pin absences, not fragments.
/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F4 (LOW, row 1358): the whole-sentence
/// pin above still overreached -- "when no other ceiling is exceeded"
/// covers only ceilings and the depth sweep, but the earlier non-ceiling
/// vetoes preempt too: check_annotation_graph (src/canonical.rs:753),
/// canonical_order (:766), reject_fragments_in_labels (:898) and
/// reject_secrets_in_labels (:964) all run before check_prepared_limits
/// (:1306). An at-ceiling, promotion-overflow module carrying a stored
/// fragment is refused infinity/encode; a cyclic one infinity/cycle
/// (both pinned behaviourally in tests/r2_inf_enc_02_tests.rs). The
/// sentence now qualifies with "when the module is otherwise valid and
/// no earlier veto fires".
#[test]
fn layout_spec_states_the_promotion_ordering_node_ceiling_refusal() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("Canonicalization may add up to one node per interpolated locator part (promotion, §6 step 2); a module at the node ceiling whose promotion would exceed it is therefore refused at encode with `infinity/limit` (kind \"nodes\"), by `check_prepared_limits` on the prepared counts (R2-INF-ENC-02) -- when the module is otherwise valid and no earlier veto fires, and no other ceiling is exceeded, since the post-promotion depth sweep runs first and may report `infinity/depth` instead."),
        "layout spec section 11 must state the promotion-ordering node-ceiling refusal as one sentence: the encode-side refusal, its `check_prepared_limits` attribution, the \'when the module is otherwise valid and no earlier veto fires\' qualification (CAND-R2-INF-ENC-02-R3-PIN1-R1-F4, row 1358), and the post-promotion depth sweep running first (CAND-R2-INF-ENC-02-R3-DOC2-R1-RES2, row 1353)"
    );
    assert!(
        flat.contains("This encoder produces no such image; an otherwise-conforming foreign image with that count is refused by the validator with `infinity/limit` (kind \"nodes\")"),
        "layout spec section 11 must scope the validator clause to otherwise-conforming foreign images (CAND-R2-INF-ENC-02-R3-DOC2-R1-F1, row 1350)"
    );
    assert!(
        !flat.contains("the validator never sees it"),
        "layout spec section 11 must not carry the unqualified 'the validator never sees it' (CAND-R2-INF-ENC-02-R3-DOC2)"
    );
    assert!(
        !flat.contains("(promotion, §2 step 2)"),
        "layout spec section 11 must not cite promotion as section 2 step 2 (CAND-R2-INF-ENC-02-R3-DOC2)"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F4 (LOW, row 1358): section 11 used to
/// name `encode_with_limits` alone as "the caller-limits entry point",
/// but `encode_into_with_limits` (src/encode.rs:162) is public and
/// enforces the caller's limits too -- the third instance of the point,
/// already filed at rows 1332 (performance.md) and 1340 (the `Limits`
/// field doc). The pin below requires the corrected plural naming in
/// section 11 and fails the old singular back.
#[test]
fn layout_spec_states_the_caller_limits_entry_points_in_section_11() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let start = spec
        .find("## 11. Limits")
        .expect("layout spec has a section 11");
    let section = &spec[start..];
    let end = section
        .find("\n## 12.")
        .expect("a section 12 bounds section 11");
    let section = &section[..end];
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("the caller-limits entry points are `encode_with_limits` and `encode_into_with_limits`"),
        "layout spec section 11 must name both encode_with_limits and encode_into_with_limits as the caller-limits entry points (CAND-R2-INF-ENC-02-R3-PIN1-R1-F4, row 1358)"
    );
    assert!(
        !flat.contains("the caller-limits entry point is `encode_with_limits`"),
        "layout spec section 11 must not name encode_with_limits alone as the caller-limits entry point (CAND-R2-INF-ENC-02-R3-PIN1-R1-F4, row 1358)"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1 (LOW, row 1309, re-scoped (a); row 1356
/// anchors the hosts): the caller-limits parentheticals in
/// docs/spec/layout.md section 6 -- the node ceiling is the default
/// `Limits::max_nodes` on the default path and `encode_with_limits`
/// enforces the caller's `Limits::max_nodes` instead -- occur once in
/// the step-5 host sentence ("The fragment list is capped too, and
/// encode is bounded on top of the veto: ...", step 5 slice) and once
/// in the section 6.1 host sentence ("Encode itself is bounded the
/// same way: ...", section 6.1 slice). Line numbers are deliberately
/// not cited: they rot on every spec re-wrap (row 1360 -- the range
/// row 1356 wrote for the 6.1 sentence went stale when row 1359
/// re-wrapped the proof sentence). The old pin counted the bare
/// parenthetical over the
/// section-6 slice, which is position-blind: deleting the step-5
/// occurrence and pasting the same phrase under 6.1 or 6.2 still
/// counted 2 (proven by the row-1356 step-zero probe). The pin now
/// requires each full host sentence exactly once over section 6, and
/// requires each host sentence exactly once inside its home slice
/// (step 5, "5. **Refuse a stored fragment.**" to step 6; section
/// 6.1, "### 6.1 Proving canonical form" to "### 6.2 Proof
/// sidecars"), so either half of a relocation fails the gate. The
/// bare-parenthetical count of exactly 2 over section 6 is kept, so
/// a third unanchored copy also fails. (The companion total-bytes
/// parenthetical is row 1330's territory and is not pinned here.)
#[test]
fn layout_spec_states_the_caller_node_ceiling_parentheticals() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section(&spec, 6, "Canonical form");
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    let step5_start = section
        .find("5. **Refuse a stored fragment.**")
        .expect("layout spec section 6 has step 5");
    let step5_end = section[step5_start..]
        .find("\n6. **Refuse a whole secret")
        .expect("layout spec section 6 step 6 bounds step 5");
    let flat_step5 = section[step5_start..step5_start + step5_end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let s61_start = section
        .find("### 6.1 Proving canonical form")
        .expect("layout spec section 6 has a 6.1");
    let s61_end = section[s61_start..]
        .find("\n### 6.2 Proof sidecars")
        .expect("layout spec section 6.2 bounds 6.1");
    let flat_s61 = section[s61_start..s61_start + s61_end]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let host_step5 = "The fragment list is capped too, and encode is bounded on top of the veto: the node ceiling is the default `Limits::max_nodes` on the default path (`encode_with_limits` enforces the caller\'s `Limits::max_nodes` instead)";
    let host_s61 = "Encode itself is bounded the same way: the node ceiling is the default `Limits::max_nodes` on the default path (`encode_with_limits` enforces the caller\'s `Limits::max_nodes` instead)";
    assert_eq!(
        flat.matches(
            "the node ceiling is the default `Limits::max_nodes` on the default path (`encode_with_limits` enforces the caller\'s `Limits::max_nodes` instead)"
        )
        .count(),
        2,
        "layout spec section 6 must state the caller-limits node-ceiling parenthetical exactly twice, once per occurrence (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    assert_eq!(
        flat.matches(host_step5).count(),
        1,
        "layout spec section 6 step 5 must state the node-ceiling parenthetical in its fragment-list host sentence exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    assert_eq!(
        flat.matches(host_s61).count(),
        1,
        "layout spec section 6.1 must state the node-ceiling parenthetical in its encode-bounded host sentence exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    assert_eq!(
        flat_step5.matches(host_step5).count(),
        1,
        "layout spec section 6 step 5 must host the node-ceiling parenthetical in place: the fragment-list host sentence must occur exactly once inside step 5 (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    assert_eq!(
        flat_s61.matches(host_s61).count(),
        1,
        "layout spec section 6.1 must host the node-ceiling parenthetical in place: the encode-bounded host sentence must occur exactly once inside section 6.1 (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC3 (LOW, row 1311): the two caller-limits sentences
/// in docs/spec/layout.md section 6 (:776-780 step 5 and :836-840 prose) named
/// only `encode_with_limits`; the canonical-proof re-encode also uses the
/// caller's limits (`encode_into_with_opts_limits` with `validated.limits`,
/// src/validate.rs:180-193). The proof-naming sentence is pinned here, exactly
/// twice over the section-6 slice, so it cannot silently regress; the row-1309
/// node-ceiling parenthetical pin is untouched (its expected string unchanged).
/// Row 1359 (CAND-R2-INF-ENC-02-R3-DOC3-R1-F1, LOW) qualified the sentence's
/// final clause: the unconditional "an image admitted under raised ceilings
/// is not refused by its own proof" is false -- a non-canonical re-encode
/// that grows (promotion) or exhausts a fixed cap (fragment-scan budget)
/// still refuses with that ceiling. The qualified sentence is pinned here;
/// the unconditional absolute is rejected by the companion test below.
/// Row 1361 (CAND-R2-INF-ENC-02-R3-DOC3-R1-F3, LOW) tightened the cited
/// range to the call itself (validate.rs:180-193; 178 is a comment, 194
/// opens the `.map_err`); the exact range text is pinned by this test, and
/// the companion test below reads src/validate.rs and asserts the call
/// site, so a move or argument change goes red instead of rotting.
#[test]
fn layout_spec_states_the_proof_reencode_uses_caller_limits() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section(&spec, 6, "Canonical form");
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        flat.matches(
            "The canonical proof's re-encode uses the caller's limits too: it calls `encode_into_with_opts_limits` with `validated.limits` (src/validate.rs:180-193), so a canonical image admitted under raised ceilings is not refused by its own proof; a non-canonical re-encode that grows or exhausts a fixed cap still refuses with that ceiling."
        )
        .count(),
        2,
        "layout spec section 6 must name the proof's caller-limits re-encode exactly twice, once per occurrence (CAND-R2-INF-ENC-02-R3-DOC3)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC3-R1-F3 (LOW, row 1361): the pin above checks
/// the citation only as prose inside layout.md -- it never reads
/// src/validate.rs, so a rustfmt/refactor move or an argument change would
/// leave the markdown green while the citation rotted (and the cited range
/// was already loose: 178 is a comment, 194 opens the `.map_err`; the call
/// is validate.rs:180-193). This test reads src/validate.rs and asserts the
/// call site: the range the spec itself cites must contain the call token
/// `encode_into_with_opts_limits` with the `validated.limits` argument, and
/// must not contain the old `Limits::default()` proof (review round 1, F1).
/// The cited range is parsed out of layout.md, not duplicated here, so the
/// test follows the doc's own claim: if the call moves, or the citation is
/// edited wrong, this goes red. (The exact range text is pinned by the test
/// above; this test pins the code the range names.)
#[test]
fn layout_spec_proof_reencode_citation_matches_validate_call_site() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let start = spec
        .find("## 6. Canonical form")
        .expect("layout spec has a section 6");
    let section = &spec[start..];
    let end = section
        .find("\n## 7.")
        .expect("a section 7 bounds section 6");
    let section = &section[..end];
    // Both citations of the call site (step 5 and section 6.1) must name
    // the same range; parse it out of the first occurrence.
    let anchor = "(src/validate.rs:";
    let mut ranges = Vec::new();
    let mut hay = section;
    while let Some(at) = hay.find(anchor) {
        let rest = &hay[at + anchor.len()..];
        let close = rest.find(')').expect("citation closes");
        let (lo, hi) = rest[..close]
            .split_once('-')
            .expect("citation range is lo-hi");
        ranges.push((
            lo.parse::<usize>().expect("citation lo is a line number"),
            hi.parse::<usize>().expect("citation hi is a line number"),
        ));
        hay = &rest[close + 1..];
    }
    assert_eq!(
        ranges.len(),
        2,
        "layout spec section 6 must cite the proof re-encode call site exactly twice (step 5 and 6.1)"
    );
    assert_eq!(
        ranges[0], ranges[1],
        "both citations of the proof re-encode call site must name the same validate.rs range"
    );
    let (lo, hi) = ranges[0];
    assert!(
        lo >= 1,
        "cited validate.rs range starts at line {lo}, but line numbers are 1-based"
    );
    assert!(
        lo <= hi,
        "cited validate.rs range {lo}-{hi} must not be inverted"
    );
    let validate =
        fs::read_to_string(repo_path("src/validate.rs")).expect("src/validate.rs exists");
    // The call token occurs exactly once in the whole file, so the region
    // check is unambiguous: this is the one proof re-encode.
    assert_eq!(
        validate.matches("encode_into_with_opts_limits").count(),
        1,
        "src/validate.rs must call encode_into_with_opts_limits exactly once (the canonical-proof re-encode)"
    );
    let vlines: Vec<&str> = validate.lines().collect();
    assert!(
        hi <= vlines.len(),
        "cited validate.rs range {lo}-{hi} must lie inside src/validate.rs ({} lines)",
        vlines.len()
    );
    let region = vlines[lo - 1..hi].join("\n");
    // The pin itself, as a predicate so the in-tree negative controls below
    // exercise the same check the live region must pass.
    let pins_call = |region: &str| {
        region.contains("encode_into_with_opts_limits") && region.contains("validated.limits")
    };
    assert!(
        pins_call(&region),
        "cited validate.rs range {lo}-{hi} must contain the proof re-encode call (encode_into_with_opts_limits with validated.limits)"
    );
    assert!(
        !region.contains("Limits::default()"),
        "cited validate.rs range {lo}-{hi} must not re-encode the proof under Limits::default() (review round 1, F1: the proof runs under the caller's limits)"
    );
    // In-tree negative controls over MUTATED region strings: the predicate
    // must FAIL when the limits argument is the default, or the call is
    // renamed away. (The live negative controls in the row-1361 record
    // prove the same against the real file.)
    let defaulted = region.replacen("validated.limits", "Limits::default()", 1);
    assert!(
        !pins_call(&defaulted),
        "a proof re-encode under Limits::default() must fail the pin"
    );
    let renamed = region.replacen("encode_into_with_opts_limits", "encode_into_with_opts", 1);
    assert!(
        !pins_call(&renamed),
        "a renamed/absent re-encode call must fail the pin"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC3-R1-F1 (LOW, row 1359): the negative pin for
/// the qualified proof sentence above. The unconditional absolute -- "so an
/// image admitted under raised ceilings is not refused by its own proof" --
/// is false as written (row 1359 counterexamples: (a) the fragment-scan
/// budget, a fixed 256 MiB cap outside `Limits`, refuses a structurally
/// valid image through the proof with `infinity/limit` kind "fragment
/// scan"; (b) promotion growth appends `Secret` children, so a foreign
/// unpromoted-locator image admitted under max_nodes=K is refused by the
/// proof re-encode with `infinity/limit` kind "nodes"). It must not
/// reappear in section 6: the qualified wording ("so a canonical image
/// admitted ...; a non-canonical re-encode that grows or exhausts a fixed
/// cap still refuses with that ceiling") does not contain the unconditional
/// phrase ("so an image admitted ..."), so this assertion is sound -- it
/// fails only if the old absolute returns.
#[test]
fn layout_spec_rejects_the_unconditional_raised_ceilings_absolute() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let start = spec
        .find("## 6. Canonical form")
        .expect("layout spec has a section 6");
    let section = &spec[start..];
    let end = section
        .find("\n## 7.")
        .expect("a section 7 bounds section 6");
    let section = &section[..end];
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        !flat.contains(
            "so an image admitted under raised ceilings is not refused by its own proof"
        ),
        "layout spec section 6 must not state the unconditional raised-ceilings absolute (CAND-R2-INF-ENC-02-R3-DOC3-R1-F1)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC4 (LOW, row 1312): the `max_annotations`
/// sentence in docs/spec/layout.md section 6 (:877-878) said "a module
/// past the caller's `max_annotations` ceiling is refused at encode",
/// but the enforced quantity is the canonical (deduped) annotation
/// table, not the module's input list: `prepare_with_limits` dedupes
/// annotations (`sorted_annotations`, src/canonical.rs:705/:741/:1290)
/// before `check_prepared_limits` checks `prepared.annotations.len()`
/// (src/canonical.rs:1424-1428). The "canonical annotation table"
/// wording is pinned here, exactly once over the section-6 slice, so it
/// cannot silently regress. The existing pin on this paragraph is
/// untouched: its two substrings survive the reword byte-identical.
/// (The 128-edge-cap and total-bytes wordings in the same paragraph are
/// other rows' territory and are not pinned here.)
/// The negative pin below asserts the old sentence's stem is absent, so
/// re-adding the old sentence next to the new wording fails this gate
/// (row 1363, first fix of CAND-R2-INF-ENC-02-R3-DOC4-R1-F2).
#[test]
fn layout_spec_states_the_max_annotations_ceiling_is_the_canonical_table() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section(&spec, 6, "Canonical form");
    // Strip `*` when flattening so the pin survives emphasis reformats
    // of the pinned word (one star, two stars, or none); a doc gate must
    // not false-positive on markup (CAND-R2-INF-ENC-02-R3-DOC4-R1-F3).
    let flat = section
        .replace('*', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        flat.matches(
            "a module whose canonical annotation table is past the caller's `max_annotations` ceiling is refused at encode, not encoded"
        )
        .count(),
        1,
        "layout spec section 6 must state that the max_annotations ceiling applies to the canonical annotation table (CAND-R2-INF-ENC-02-R3-DOC4)"
    );
    assert!(
        !flat.contains("a module past the caller's `max_annotations` ceiling"),
        "layout spec section 6 must not restate the old sentence that a module past the caller's `max_annotations` ceiling is refused at encode (CAND-R2-INF-ENC-02-R3-DOC4-R1-F2)"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1 (LOW, row 1309, re-scoped (a)): the
/// node-ceiling sentence in docs/spec/layout.md section 11 (:1150-1157)
/// attributes the refusal to `check_prepared_limits` on the prepared
/// counts with kind "nodes". Row 1308's pin
/// (`layout_spec_states_the_promotion_ordering_node_ceiling_refusal`)
/// covers the ordering qualification, the depth-sweep-first clause, the
/// foreign-image validator clause and the section-6-step-2 citation, but
/// not this attribution clause -- a reword that dropped the mechanism
/// would stay green there. Flattened assertions on the section-11 slice
/// only (heading "## 11. Limits" to the next "\n## 12."), so the pin
/// fails if the clause leaves section 11 even if the words survive
/// elsewhere in the spec.
#[test]
fn layout_spec_states_the_node_ceiling_check_prepared_limits_clause() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        flat.matches(
            "refused at encode with `infinity/limit` (kind \"nodes\"), by `check_prepared_limits` on the prepared counts (R2-INF-ENC-02)"
        )
        .count(),
        1,
        "layout spec section 11 must attribute the node-ceiling refusal to check_prepared_limits on the prepared counts with kind nodes exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
}

/// The four row-1307 attribution sentences, flattened (whitespace-joined,
/// so the pins are on the words, not the line breaks). Hoisted to consts so
/// the gate and the row-1355 meta-tests below share one wording.
const MIRROR_CLOSURE_DOC_B_SENTENCE: &str = "The mirror was closed by CAND-R2-INF-ENC-02-R3-MIRROR-01 (row 1307), which added the Array, Interpolate, and SchemaField type-enum slot arms";
const MIRROR_CLOSURE_BUDGET_SENTENCE: &str = "(CAND-R2-INF-ENC-02-R3-MIRROR-01, row 1307, closed the mirror by adding the Array, Interpolate, and SchemaField type-enum slot arms)";
const MIRROR_CLOSURE_ENCODE_SENTENCE: &str = "the mirror was closed by CAND-R2-INF-ENC-02-R3-MIRROR-01, row 1307, which added the Array, Interpolate, and SchemaField type-enum slot arms";
const MIRROR_CLOSURE_CHANGELOG_SENTENCE: &str = "the decoded-budget mirror is closed (CAND-R2-INF-ENC-02-R3-MIRROR-01, row 1307), so `check_prepared_decoded_budget` charges the Array-children `NodeId`, Interpolate-part `InterpPart`, and SchemaField type-enum member `String` slots exactly as `decode` does";

/// The three `.rs` item anchors the row-1355 slicer pins on (round 2):
/// hoisted to consts so the gate and the source-level meta-tests below
/// share one anchor per item -- a typo in one place cannot silently test
/// a different item.
const MIRROR_CLOSURE_DOC_B_ANCHOR: &str =
    "fn check_prepared_limits(prepared: &Prepared, limits: Limits)";
const MIRROR_CLOSURE_BUDGET_ANCHOR: &str =
    "fn check_prepared_decoded_budget(prepared: &Prepared, limits: Limits)";
const MIRROR_CLOSURE_ENCODE_ANCHOR: &str =
    "pub fn encode_with_limits(module: &InfinityModule, limits: Limits)";

/// Slice the rustdoc block documenting the item at `anchor` out of `src`:
/// the item declaration, walked back over its contiguous `///` doc lines.
/// Generalises `max_decoded_bytes_field_doc` (row 1339: anchoring on the
/// item declaration, not a whole-file `.find` of the doc's opening phrase,
/// so a duplicate phrase above the item cannot widen the slice). A sentence
/// moved to a `//` comment, another function's rustdoc, or the sibling doc
/// block is outside the slice, so it cannot keep the pin green (row 1355).
fn doc_block_before<'a>(src: &'a str, anchor: &str) -> &'a str {
    let item_at = src.find(anchor).expect("doc-block anchor exists");
    let item_line_start = src[..item_at].rfind('\n').map_or(0, |i| i + 1);
    let mut doc_start = item_line_start;
    while doc_start > 0 {
        let prev_line_start = src[..doc_start - 1].rfind('\n').map_or(0, |i| i + 1);
        if src[prev_line_start..doc_start]
            .trim_start()
            .starts_with("///")
        {
            doc_start = prev_line_start;
        } else {
            break;
        }
    }
    &src[doc_start..item_line_start]
}

/// Flatten a rustdoc slice the way the pins read it: `///` markers stripped,
/// whitespace-joined, so the pin is on the words, not the line breaks.
fn flatten_doc(doc: &str) -> String {
    doc.replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Build the four location flats the gate pins (row 1355, round 3) from
/// caller-supplied source text: the three `.rs` doc-block slices plus the
/// whole-file CHANGELOG.md flatten (the changelog sentence has no rustdoc
/// block to slice). The live gate and the mutation tests below share this
/// one builder, so a widening of any single call site -- e.g. replacing
/// the encode slice with a whole-file flatten -- is visible to the
/// mutation tests: the mutated source goes through the same code the gate
/// runs, and the pin must fail.
fn mirror_closure_attribution_flats_from(
    canonical: &str,
    encode: &str,
    changelog: &str,
) -> (String, String, String, String) {
    let doc_b_flat = flatten_doc(doc_block_before(canonical, MIRROR_CLOSURE_DOC_B_ANCHOR));
    let budget_flat = flatten_doc(doc_block_before(canonical, MIRROR_CLOSURE_BUDGET_ANCHOR));
    let encode_flat = flatten_doc(doc_block_before(encode, MIRROR_CLOSURE_ENCODE_ANCHOR));
    let changelog_flat = changelog.split_whitespace().collect::<Vec<_>>().join(" ");
    (doc_b_flat, budget_flat, encode_flat, changelog_flat)
}

/// Read the four live location flats the gate pins (row 1355): the live
/// gate is the thin file-reading wrapper over
/// `mirror_closure_attribution_flats_from` above.
fn mirror_closure_attribution_flats() -> (String, String, String, String) {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("src/encode.rs exists");
    let changelog = fs::read_to_string(repo_path("CHANGELOG.md")).expect("CHANGELOG.md exists");
    mirror_closure_attribution_flats_from(&canonical, &encode, &changelog)
}

/// Pin the four row-1307 attribution sentences, one per location (row 1355):
/// each `.rs` sentence is counted inside its own doc-block slice, so a
/// sentence swapped into the sibling doc block, moved into another
/// function's rustdoc, or parked in a `//` comment fails its own pin (the
/// old whole-file flatten counted one occurrence anywhere in the file and
/// stayed green under all three moves). Hoisted to a helper so the
/// row-1355 meta-tests below can replay the moves against the same pin
/// the gate uses.
fn assert_mirror_closure_attribution_pins(
    doc_b_flat: &str,
    budget_flat: &str,
    encode_flat: &str,
    changelog_flat: &str,
) {
    assert_eq!(
        doc_b_flat.matches(MIRROR_CLOSURE_DOC_B_SENTENCE).count(),
        1,
        "canonical.rs Doc B must attribute the closed mirror to row 1307 exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    assert_eq!(
        budget_flat
            .matches(MIRROR_CLOSURE_BUDGET_SENTENCE)
            .count(),
        1,
        "canonical.rs check_prepared_decoded_budget doc must attribute the closed mirror to row 1307 exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    assert_eq!(
        encode_flat.matches(MIRROR_CLOSURE_ENCODE_SENTENCE).count(),
        1,
        "src/encode.rs must attribute the closed mirror to row 1307 exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    assert_eq!(
        changelog_flat
            .matches(MIRROR_CLOSURE_CHANGELOG_SENTENCE)
            .count(),
        1,
        "CHANGELOG.md must attribute the closed mirror to row 1307 exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1 (LOW, row 1309, re-scoped (b)): the four
/// locations that state the decoded-budget mirror is closed must keep
/// the row-1307 attribution -- the mirror was closed by
/// CAND-R2-INF-ENC-02-R3-MIRROR-01 (row 1307), which added the Array,
/// Interpolate, and SchemaField type-enum slot arms. Row 1307's own pin
/// (`prepared_decoded_budget_mirror_is_closed`) covers the three arms,
/// the unconditional term-for-term claim, and the absence of the
/// three-class exception language, but not the attribution itself: a
/// reword could drop "row 1307" from a location and the mirror would
/// still read closed while its provenance was gone. Each location's
/// exact flattened wording is pinned once inside its own doc-block
/// slice (`doc_block_before`, row 1355): the old whole-file flatten
/// counted one occurrence anywhere in the file, so the two
/// `canonical.rs` sentences could be swapped between the two doc
/// blocks, and any sentence could move into a `//` comment or another
/// function's rustdoc, with all assertions staying green. A dropped,
/// reworded, swapped, or relocated attribution fails the gate.
#[test]
fn mirror_closure_attribution_is_pinned_in_all_four_locations() {
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) = mirror_closure_attribution_flats();
    assert_mirror_closure_attribution_pins(
        &doc_b_flat,
        &budget_flat,
        &encode_flat,
        &changelog_flat,
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355): meta-test for the
/// Doc B slice. The reviewer proved the old whole-file gate by mutation:
/// the Doc B sentence moved to a `//` comment kept the whole-file count
/// at 1, so the gate stayed green. This test replays that move in memory:
/// the sentence is removed from the Doc B slice -- as if parked in a `//`
/// comment elsewhere in the file, which is outside the slice, so the words
/// surviving elsewhere cannot keep the pin green -- and the gate's pin
/// must fail.
#[test]
#[should_panic(expected = "canonical.rs Doc B must attribute the closed mirror")]
fn mirror_attribution_pin_rejects_doc_b_sentence_moved_to_line_comment() {
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) = mirror_closure_attribution_flats();
    let mutated_flat = doc_b_flat.replacen(MIRROR_CLOSURE_DOC_B_SENTENCE, "", 1);
    assert_ne!(
        mutated_flat, doc_b_flat,
        "the mutation must remove the Doc B sentence from the Doc B slice"
    );
    // The words survive elsewhere in the file: the detached sentence parked
    // in a `//` comment keeps the whole-file wording intact.
    let parked_elsewhere = format!("{mutated_flat} // {MIRROR_CLOSURE_DOC_B_SENTENCE}");
    assert!(
        parked_elsewhere.contains(MIRROR_CLOSURE_DOC_B_SENTENCE),
        "the detached Doc B sentence survives elsewhere in the file as a // comment"
    );
    // The gate's pin must fail: the sentence is gone from the Doc B slice.
    assert_mirror_closure_attribution_pins(
        &mutated_flat,
        &budget_flat,
        &encode_flat,
        &changelog_flat,
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355): meta-test for the
/// `check_prepared_decoded_budget` doc slice. Same shape as the Doc B
/// meta-test above: the budget sentence moved to a `//` comment kept the
/// old whole-file count at 1; replayed in memory against the slice, the
/// gate's pin must fail.
#[test]
#[should_panic(
    expected = "canonical.rs check_prepared_decoded_budget doc must attribute the closed mirror"
)]
fn mirror_attribution_pin_rejects_budget_sentence_moved_to_line_comment() {
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) = mirror_closure_attribution_flats();
    let mutated_flat = budget_flat.replacen(MIRROR_CLOSURE_BUDGET_SENTENCE, "", 1);
    assert_ne!(
        mutated_flat, budget_flat,
        "the mutation must remove the budget sentence from the budget slice"
    );
    // The words survive elsewhere in the file: the detached sentence parked
    // in a `//` comment keeps the whole-file wording intact.
    let parked_elsewhere = format!("{mutated_flat} // {MIRROR_CLOSURE_BUDGET_SENTENCE}");
    assert!(
        parked_elsewhere.contains(MIRROR_CLOSURE_BUDGET_SENTENCE),
        "the detached budget sentence survives elsewhere in the file as a // comment"
    );
    // The gate's pin must fail: the sentence is gone from the budget slice.
    assert_mirror_closure_attribution_pins(
        &doc_b_flat,
        &mutated_flat,
        &encode_flat,
        &changelog_flat,
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355): meta-test for the
/// `encode_with_limits` doc slice. Same shape as the Doc B meta-test
/// above: the encode sentence moved to a `//` comment kept the old
/// whole-file count at 1; replayed in memory against the slice, the
/// gate's pin must fail.
#[test]
#[should_panic(expected = "src/encode.rs must attribute the closed mirror")]
fn mirror_attribution_pin_rejects_encode_sentence_moved_to_line_comment() {
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) = mirror_closure_attribution_flats();
    let mutated_flat = encode_flat.replacen(MIRROR_CLOSURE_ENCODE_SENTENCE, "", 1);
    assert_ne!(
        mutated_flat, encode_flat,
        "the mutation must remove the encode sentence from the encode slice"
    );
    // The words survive elsewhere in the file: the detached sentence parked
    // in a `//` comment keeps the whole-file wording intact.
    let parked_elsewhere = format!("{mutated_flat} // {MIRROR_CLOSURE_ENCODE_SENTENCE}");
    assert!(
        parked_elsewhere.contains(MIRROR_CLOSURE_ENCODE_SENTENCE),
        "the detached encode sentence survives elsewhere in the file as a // comment"
    );
    // The gate's pin must fail: the sentence is gone from the encode slice.
    assert_mirror_closure_attribution_pins(
        &doc_b_flat,
        &budget_flat,
        &mutated_flat,
        &changelog_flat,
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355): meta-test for the
/// two `canonical.rs` slices. The reviewer proved the old whole-file gate
/// by mutation: the Doc B sentence and the `check_prepared_decoded_budget`
/// sentence swapped between the two doc blocks kept both whole-file
/// counts at 1, so the gate stayed green. This test replays that swap in
/// memory: each slice holds the other's sentence, so each slice lacks its
/// own -- the words survive in the file, but neither pin sees its sentence
/// in its own slice, and the gate's pin must fail.
#[test]
#[should_panic(expected = "canonical.rs Doc B must attribute the closed mirror")]
fn mirror_attribution_pin_rejects_swapped_canonical_sentences() {
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) = mirror_closure_attribution_flats();
    let swapped_b = doc_b_flat.replacen(
        MIRROR_CLOSURE_DOC_B_SENTENCE,
        MIRROR_CLOSURE_BUDGET_SENTENCE,
        1,
    );
    let swapped_budget = budget_flat.replacen(
        MIRROR_CLOSURE_BUDGET_SENTENCE,
        MIRROR_CLOSURE_DOC_B_SENTENCE,
        1,
    );
    assert!(
        !swapped_b.contains(MIRROR_CLOSURE_DOC_B_SENTENCE),
        "the swapped Doc B slice must lack its own sentence"
    );
    assert!(
        !swapped_budget.contains(MIRROR_CLOSURE_BUDGET_SENTENCE),
        "the swapped budget slice must lack its own sentence"
    );
    // The words survive in the file: the swap keeps both whole-file counts
    // at 1, which is exactly why the old gate stayed green.
    let whole = format!("{swapped_b} {swapped_budget}");
    assert_eq!(
        whole.matches(MIRROR_CLOSURE_DOC_B_SENTENCE).count(),
        1,
        "the swapped Doc B sentence survives elsewhere in the file"
    );
    assert_eq!(
        whole.matches(MIRROR_CLOSURE_BUDGET_SENTENCE).count(),
        1,
        "the swapped budget sentence survives elsewhere in the file"
    );
    // The gate's pin must fail on the Doc B assert first.
    assert_mirror_closure_attribution_pins(
        &swapped_b,
        &swapped_budget,
        &encode_flat,
        &changelog_flat,
    );
}

/// Remove the raw (line-wrapped) span of a flattened sentence from `src`
/// (round 2, review round 1 finding 1 MEDIUM): the sentence as it appears in
/// the source is wrapped across `///` lines, so the flattened const cannot
/// match it -- a `replacen` on the flattened wording is a no-op (the
/// reviewer's own probe found this). Locate the span inside the item's own
/// doc block -- from `start_marker` to the end of `end_marker` -- and remove
/// exactly that span from the source with `replacen(RAW_SPAN, "", 1)`. The
/// markers are asserted unique in the block and the span unique in the file,
/// so the removal cannot take a different copy.
fn remove_sentence_span_from_source(
    src: &str,
    anchor: &str,
    start_marker: &str,
    end_marker: &str,
) -> String {
    let block = doc_block_before(src, anchor);
    assert_eq!(
        block.matches(start_marker).count(),
        1,
        "the sentence start marker is unique in the item doc block"
    );
    assert_eq!(
        block.matches(end_marker).count(),
        1,
        "the sentence end marker is unique in the item doc block"
    );
    let start = block
        .find(start_marker)
        .expect("sentence start marker exists in the item doc block");
    let end = start
        + block[start..]
            .find(end_marker)
            .expect("sentence end marker exists in the item doc block")
        + end_marker.len();
    let raw_span = &block[start..end];
    assert_eq!(
        src.matches(raw_span).count(),
        1,
        "the raw sentence span is unique in the source file"
    );
    let mutated = src.replacen(raw_span, "", 1);
    assert_ne!(
        mutated, src,
        "the mutation must remove the sentence from the source"
    );
    mutated
}

/// Flatten a whole source file the way the old gate read it (round 3):
/// `///` markers stripped, whitespace-joined. Used only by the
/// whole-file-widening rejection tests below, to prove the moved sentence
/// survives whole-file (count 1) -- so a slicer that returned the whole
/// file would keep the pin green, and only the real doc-block slice fails
/// it.
fn flatten_whole_file(src: &str) -> String {
    src.replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Move the sentence span out of its own doc block into a trailing `//`
/// comment (round 3): remove the raw span from the source with
/// `remove_sentence_span_from_source`, then append the flattened sentence
/// as a `//` line at the end of the file. The words survive whole-file --
/// a whole-file flatten still counts 1 -- but the item's own doc-block
/// slice no longer contains them, so a slicer that returns the item's
/// doc block must fail the pin, while a whole-file widening keeps it green.
fn move_sentence_span_to_line_comment(
    src: &str,
    anchor: &str,
    start_marker: &str,
    end_marker: &str,
    sentence: &str,
) -> String {
    let mut mutated = remove_sentence_span_from_source(src, anchor, start_marker, end_marker);
    mutated.push_str(&format!("\n// {sentence}\n"));
    mutated
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355, round 2): source-level
/// mutation test for the Doc B slice (review round 1, finding 1 MEDIUM).
/// The round-1 meta-tests mutated only the flat `String`s returned by
/// `mirror_closure_attribution_flats()`; none fed mutated source text to
/// `doc_block_before`, so the slicer itself was untested. This test removes
/// the sentence from the live source text and re-slices with
/// `doc_block_before` on the MUTATED source: the pin must see count 0.
/// NOTE: removal alone does not discriminate the slicer from a whole-file
/// flatten (both see 0 once the words are gone); the discriminating backstop
/// is `mirror_attribution_pin_rejects_whole_file_slicer` below, where the
/// sentence survives as a `//` comment.
#[test]
fn mirror_attribution_slicer_sees_doc_b_sentence_removed_from_source() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let mutated = remove_sentence_span_from_source(
        &canonical,
        MIRROR_CLOSURE_DOC_B_ANCHOR,
        "The mirror was",
        "slot arms",
    );
    let mutated_flat = flatten_doc(doc_block_before(&mutated, MIRROR_CLOSURE_DOC_B_ANCHOR));
    assert_eq!(
        mutated_flat.matches(MIRROR_CLOSURE_DOC_B_SENTENCE).count(),
        0,
        "the Doc B slice of the mutated source must not contain the removed sentence"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355, round 2): source-level
/// mutation test for the `check_prepared_decoded_budget` slice. Same shape
/// as the Doc B test above: remove the sentence from the live source text,
/// re-slice with `doc_block_before` on the MUTATED source, assert count 0.
#[test]
fn mirror_attribution_slicer_sees_budget_sentence_removed_from_source() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let mutated = remove_sentence_span_from_source(
        &canonical,
        MIRROR_CLOSURE_BUDGET_ANCHOR,
        "(CAND-R2-INF-ENC-02-R3-MIRROR-01,",
        "slot arms",
    );
    let mutated_flat = flatten_doc(doc_block_before(&mutated, MIRROR_CLOSURE_BUDGET_ANCHOR));
    assert_eq!(
        mutated_flat.matches(MIRROR_CLOSURE_BUDGET_SENTENCE).count(),
        0,
        "the budget slice of the mutated source must not contain the removed sentence"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355, round 2): source-level
/// mutation test for the `encode_with_limits` slice. Same shape as the Doc B
/// test above: remove the sentence from the live source text, re-slice with
/// `doc_block_before` on the MUTATED source, assert count 0.
#[test]
fn mirror_attribution_slicer_sees_encode_sentence_removed_from_source() {
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("src/encode.rs exists");
    let mutated = remove_sentence_span_from_source(
        &encode,
        MIRROR_CLOSURE_ENCODE_ANCHOR,
        "the mirror was closed by",
        "slot arms",
    );
    let mutated_flat = flatten_doc(doc_block_before(&mutated, MIRROR_CLOSURE_ENCODE_ANCHOR));
    assert_eq!(
        mutated_flat.matches(MIRROR_CLOSURE_ENCODE_SENTENCE).count(),
        0,
        "the encode slice of the mutated source must not contain the removed sentence"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355, round 2): plant test
/// (review round 1, finding 1 MEDIUM). The Doc B sentence is removed from
/// its own doc block and planted as a `///` line in the
/// `check_prepared_decoded_budget` doc block, in mutated source text.
/// Re-slicing the true item must give count 0 -- the planted copy must not
/// satisfy the pin -- while the budget slice is asserted to contain the
/// planted copy, proving the plant took.
#[test]
fn mirror_attribution_slicer_rejects_doc_b_sentence_planted_in_budget_doc() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let mut mutated = remove_sentence_span_from_source(
        &canonical,
        MIRROR_CLOSURE_DOC_B_ANCHOR,
        "The mirror was",
        "slot arms",
    );
    let budget_at = mutated
        .find(MIRROR_CLOSURE_BUDGET_ANCHOR)
        .expect("budget anchor exists in mutated source");
    let budget_line_start = mutated[..budget_at].rfind('\n').map_or(0, |i| i + 1);
    mutated.insert_str(
        budget_line_start,
        &format!("/// {MIRROR_CLOSURE_DOC_B_SENTENCE}\n"),
    );
    let doc_b_flat = flatten_doc(doc_block_before(&mutated, MIRROR_CLOSURE_DOC_B_ANCHOR));
    assert_eq!(
        doc_b_flat.matches(MIRROR_CLOSURE_DOC_B_SENTENCE).count(),
        0,
        "the planted Doc B sentence in another item's rustdoc must not satisfy the Doc B pin"
    );
    let budget_flat = flatten_doc(doc_block_before(&mutated, MIRROR_CLOSURE_BUDGET_ANCHOR));
    assert_eq!(
        budget_flat.matches(MIRROR_CLOSURE_DOC_B_SENTENCE).count(),
        1,
        "the planted Doc B sentence must be present in the budget slice (the plant took)"
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355, round 2):
/// whole-file-slicer rejection test (review round 1, finding 1 MEDIUM). The
/// Doc B sentence is moved to a `//` comment in mutated source text. The
/// whole-file flatten still counts it (asserted: 1), so a slicer that
/// returned the whole file would keep the pin green; the real slicer
/// excludes it, so the gate's pin must fail. This test FAILS if
/// `doc_block_before` is replaced by a whole-file flatten (the pin would see
/// count 1 and not panic, failing the `#[should_panic]`).
/// NOTE on the specified form: feeding the whole-file flat itself to the pin
/// cannot fail it -- the parked sentence keeps the whole-file count at 1, so
/// the pin passes -- which is exactly the hole. The backstop is therefore
/// the discriminating form below: assert whole-file survival AND assert the
/// pin panics on the real slice.
/// (Round 3: the mutated source now goes through the shared
/// `mirror_closure_attribution_flats_from` builder the live gate uses,
/// instead of manually reconstructing the flats -- so a widening of the
/// live Doc B call site is visible to this test, exactly as the round-2
/// review required for encode.)
#[test]
#[should_panic(expected = "canonical.rs Doc B must attribute the closed mirror")]
fn mirror_attribution_pin_rejects_whole_file_slicer() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let mutated = move_sentence_span_to_line_comment(
        &canonical,
        MIRROR_CLOSURE_DOC_B_ANCHOR,
        "The mirror was",
        "slot arms",
        MIRROR_CLOSURE_DOC_B_SENTENCE,
    );
    // The moved sentence survives whole-file: a whole-file flatten still
    // counts 1, so a whole-file slicer would keep the pin green.
    assert_eq!(
        flatten_whole_file(&mutated)
            .matches(MIRROR_CLOSURE_DOC_B_SENTENCE)
            .count(),
        1,
        "the moved Doc B sentence survives in a whole-file flatten"
    );
    // The mutated source goes through the SAME shared builder the live
    // gate uses: the real slicer excludes the `//` comment, so the gate's
    // pin must fail on the Doc B assert first.
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("src/encode.rs exists");
    let changelog = fs::read_to_string(repo_path("CHANGELOG.md")).expect("CHANGELOG.md exists");
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) =
        mirror_closure_attribution_flats_from(&mutated, &encode, &changelog);
    assert_mirror_closure_attribution_pins(
        &doc_b_flat,
        &budget_flat,
        &encode_flat,
        &changelog_flat,
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355, round 3): encode
/// whole-file-widening rejection test -- the review round 2 MEDIUM. The
/// round-2 tests called `doc_block_before` directly and never exercised
/// `mirror_closure_attribution_flats`, so replacing only the live encode
/// call site with a whole-file flatten (`let encode_flat =
/// flatten_doc(&encode);`) left all 11 mirror tests green: the live encode
/// call site was untested. This test is the reviewer's specified missing
/// test: the encode sentence is moved from its rustdoc into a `//`
/// comment, and the mutated source is passed through the shared builder
/// the live gate uses. The whole-file flatten still counts the moved
/// sentence (asserted: 1), so a widened encode call site would keep the
/// pin green; the real slice excludes the `//` comment, so the encode pin
/// must fail. This test FAILS if the encode call site is widened to a
/// whole-file flatten (the pin would see count 1 and not panic, failing
/// the `#[should_panic]`).
#[test]
#[should_panic(expected = "src/encode.rs must attribute the closed mirror")]
fn mirror_attribution_pin_rejects_encode_whole_file_widening() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("src/encode.rs exists");
    let mutated_encode = move_sentence_span_to_line_comment(
        &encode,
        MIRROR_CLOSURE_ENCODE_ANCHOR,
        "the mirror was closed by",
        "slot arms",
        MIRROR_CLOSURE_ENCODE_SENTENCE,
    );
    // The moved sentence survives whole-file: a whole-file flatten still
    // counts 1, so a widened encode call site would keep the pin green.
    assert_eq!(
        flatten_whole_file(&mutated_encode)
            .matches(MIRROR_CLOSURE_ENCODE_SENTENCE)
            .count(),
        1,
        "the moved encode sentence survives in a whole-file flatten"
    );
    let changelog = fs::read_to_string(repo_path("CHANGELOG.md")).expect("CHANGELOG.md exists");
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) =
        mirror_closure_attribution_flats_from(&canonical, &mutated_encode, &changelog);
    assert_mirror_closure_attribution_pins(
        &doc_b_flat,
        &budget_flat,
        &encode_flat,
        &changelog_flat,
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1-R1-F1 (LOW, row 1355, round 3): budget
/// whole-file-widening rejection test. Same hole as the encode call site:
/// the round-2 tests never exercised the live budget call site either, so
/// widening only the budget flat (`let budget_flat =
/// flatten_doc(&canonical);`) would also have passed every test. Same
/// shape as the encode test above: the budget sentence is moved from its
/// rustdoc into a `//` comment, the mutated source goes through the shared
/// builder the live gate uses, whole-file survival is asserted (count 1),
/// and the budget pin must fail. This test FAILS if the budget call site
/// is widened to a whole-file flatten.
#[test]
#[should_panic(
    expected = "canonical.rs check_prepared_decoded_budget doc must attribute the closed mirror"
)]
fn mirror_attribution_pin_rejects_budget_whole_file_widening() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let mutated_canonical = move_sentence_span_to_line_comment(
        &canonical,
        MIRROR_CLOSURE_BUDGET_ANCHOR,
        "(CAND-R2-INF-ENC-02-R3-MIRROR-01,",
        "slot arms",
        MIRROR_CLOSURE_BUDGET_SENTENCE,
    );
    // The moved sentence survives whole-file: a whole-file flatten still
    // counts 1, so a widened budget call site would keep the pin green.
    assert_eq!(
        flatten_whole_file(&mutated_canonical)
            .matches(MIRROR_CLOSURE_BUDGET_SENTENCE)
            .count(),
        1,
        "the moved budget sentence survives in a whole-file flatten"
    );
    let encode = fs::read_to_string(repo_path("src/encode.rs")).expect("src/encode.rs exists");
    let changelog = fs::read_to_string(repo_path("CHANGELOG.md")).expect("CHANGELOG.md exists");
    let (doc_b_flat, budget_flat, encode_flat, changelog_flat) =
        mirror_closure_attribution_flats_from(&mutated_canonical, &encode, &changelog);
    assert_mirror_closure_attribution_pins(
        &doc_b_flat,
        &budget_flat,
        &encode_flat,
        &changelog_flat,
    );
}

/// CAND-R2-INF-ENC-02-R3-PIN1 (LOW, row 1309, re-scoped (b)/(c)): two
/// `src/canonical.rs` sentences the row-1296 round-3 review found
/// unpinned. (b) Doc B's exact-numbers sentence -- "the numbers checked
/// are exactly the numbers that will be emitted and that the decoder
/// will count" -- was FALSE before row 1307 (the decoder counted three
/// slot classes the encoder did not check) and is TRUE now that the arms
/// exist; row 1307's pin covers the term-for-term phrase but not this
/// sentence. The constraint-enum-item `String` slot is charged on BOTH
/// sides (CAND-R2-INF-DEC-03-R3-F1-R1-F1, row 1234), so it does not break
/// the equality either. (c) The `prepare_with_limits` rustdoc sentence --
/// "a strict-profile encoding is refused here instead of producing an
/// image the strict decoder refuses" -- was FALSE before row 1307 (the
/// round-3 F1 probe encoded Ok under strict) and is TRUE now; its
/// executable pin is the strict canary
/// `r2_inf_enc02_mirror1307_strict_canary_encode_refuses`
/// (tests/decode_budget_tests.rs, landed by row 1307), and this test is
/// the prose pin. Row 1357 (CAND-R2-INF-ENC-02-R3-PIN1-R1-F3) reworded
/// the sentence: "refused here" was imprecise for the deferred ceilings
/// (the emitted-table counts, working bytes and total size are refused
/// in `encode_prepared_into`, not in `prepare_with_limits`), so the
/// sentence now says where each ceiling is refused; the corrected
/// wording is pinned here. (d) Row 1357 also lists the emitted-table
/// counts as ordering exceptions in the `check_prepared_limits`
/// enumeration paragraph, pinned here as the third assertion. All three
/// sentences are pinned flattened (rustdoc `///` markers stripped
/// first), exactly once each.
#[test]
fn canonical_rs_states_the_exact_numbers_and_strict_refusal_sentences() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let flat = canonical
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        flat.matches(
            "the numbers checked are exactly the numbers that will be emitted and that the decoder will count"
        )
        .count(),
        1,
        "canonical.rs Doc B must state the exact-numbers sentence exactly once (CAND-R2-INF-ENC-02-R3-PIN1)"
    );
    // Row 1384 (CAND-R2-INF-ENC-02-R3-DEF1): the sentence was reworded
    // to include the emission re-check; the pin tracks the live wording,
    // still exactly once.
    assert_eq!(
        flat.matches(
            "a strict-profile encoding is refused at encode (here, for the prepared ceilings and the decoded budget; in `encode_prepared_into`, for the total size, then the prepared ceilings re-checked under the emission limits, then the emitted-table and working-bytes ceilings) instead of producing an image the strict decoder refuses"
        )
        .count(),
        1,
        "canonical.rs prepare_with_limits doc must state the corrected strict-refusal sentence exactly once (CAND-R2-INF-ENC-02-R3-PIN1-R1-F3)"
    );
    assert_eq!(
        flat.matches(
            "and the emitted-table counts (`\"children\"`, `\"fields\"`, `\"parts\"`, `\"edges\"`, `\"aux\"`), which the encoder likewise checks only in `check_emitted_limits`, after the prepared ceilings"
        )
        .count(),
        1,
        "canonical.rs check_prepared_limits doc must list the emitted-table counts as ordering exceptions exactly once (CAND-R2-INF-ENC-02-R3-PIN1-R1-F3)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC5 (LOW, row 1313): the depth-ceiling sentence
/// in docs/spec/layout.md section 11 (:1129-1135) stated the default-path
/// behaviour as live fact -- "Encoding enforces the same depth ceiling the
/// decoder does: `prepare()` passes `Limits::default().max_depth` (4096),
/// so a module deeper than that is refused at encode" -- but under
/// `encode_with_limits`, `prepare_with_limits` passes the caller's
/// `max_depth` (src/canonical.rs:602), so a 5,000-deep chain with
/// `max_depth: 8192` encodes Ok and the default decoder refuses it
/// (step-zero probe, row 1313 record). The sentence is now scoped to the
/// default path and names the caller ceiling; both halves are pinned here,
/// exactly once each over the section-11 slice (heading "## 11. Limits" to
/// the next "\n## 12."), so a reword that drops the scoping fails the
/// gate. The adjacent node-ceiling sentence (:1150-1157) is row 1308's
/// territory and is not pinned here.
/// The negative pins below assert the old unscoped sentence (and its
/// case-sensitive stem) are absent, so re-adding the pre-1313 sentence
/// next to the new scoped wording fails this gate (row 1367, first fix
/// of CAND-R2-INF-ENC-02-R3-DOC5-R1-F3). The stem is capital-E on
/// purpose: the live scoped sentence reads "On the default path,
/// encoding enforces ..." (lowercase), so it must not trip the pin.
///
/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F2 (LOW, row 1366): the "still
/// encodes" half was still false two ways -- (a) a module AT the
/// caller's ceiling whose promotion grows past it is refused with
/// `infinity/depth` (Shape B: input depth 8192, `max_depth` 8192,
/// encoded depth 8193), so the sentence now says "post-promotion
/// depth"; (b) the annotation-ordering pass's fixed 65,536-entry
/// render-stack valve (`MAX_RENDER_STACK`, src/canonical.rs)
/// refuses a nested single-element `Array` chain deeper than about
/// 32,768 levels with `infinity/limit` (kind "annotation key render
/// stack") no matter how high the caller's `max_depth` is -- a
/// 70,000-deep annotated `Array` chain under `max_depth: 100,000`
/// is refused this way (probe-verified live pre-edit, 5 passed in
/// scratch/doc1366/probe.log; bisection: 32,769 encodes, 32,770
/// trips). The valve caps retained `RenderAction` entries, not
/// levels, so the threshold is shape-specific (row 1499): a
/// 70,000-deep annotated `Unary` chain encodes under the same
/// ceiling, and the sentences below are scoped to the `Array`
/// fixture. The stale comment in src/canonical.rs `render_key_exact` ("depth is
/// capped at 4096 by validate") is corrected in the same row; the
/// valve is NOT scaled to `limits.max_depth` (coordinator
/// decision: documentation route, no production behaviour change).
/// The new sentences are pinned below, each exactly once over the
/// section-11 slice, and the behaviour is pinned in
/// r2_inf_enc_02_tests.rs.
///
/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F1 (LOW, row 1365): the caller-ceiling
/// half was still unconditional -- a module deeper than the caller's
/// ceiling is refused with `infinity/depth` only when depth is the first
/// violated check (`validate_structure` checks `max_nodes` before
/// `check_depth`, src/ir.rs; reachability and cycles run first). The
/// sentence now carries the row-1308 qualifier ("when the module is
/// otherwise valid and no earlier veto fires, and no other ceiling is
/// exceeded"), and the mixed node+depth / deep-cyclic behaviour is
/// pinned behaviourally in r2_inf_enc_02_tests.rs.
///
/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F1-R1-F1 (LOW, row 1497): the
/// default-path half was still unconditional -- a module deeper than the
/// default ceiling is refused with `infinity/depth` only when depth is the
/// first violated check (`validate_structure` checks `max_nodes` before
/// `check_depth`, src/ir.rs; the default path is no exception). The
/// sentence now carries the row-1308 qualifier too, and the mixed
/// node+depth behaviour under the defaults is pinned behaviourally in
/// r2_inf_enc_02_tests.rs. (The row as filed carried 4096 as the default
/// node ceiling; live it is 4,194,304 -- `Limits::default().max_nodes`,
/// src/layout.rs -- 4096 is the `strict()` value. The behavioural test
/// uses the live 4,194,304.)
///
/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F1 (LOW, row 1499): the
/// render-stack sentences above (and in layout.md section 11 and
/// src/canonical.rs `render_key_exact`) stated the ~32,768-level
/// threshold and the 70k/30k instances as a universal annotated-subject
/// limit, but the valve caps retained `RenderAction` entries
/// (the `stack.len() > MAX_RENDER_STACK` check in `render_key_exact`), so the
/// threshold is shape-dependent: a nested single-element `Array` chain
/// retains `Seq` + `Comma` per level (render_key_seq_item,
/// the `I::Array` arm) and trips past 32,769 levels (32,769
/// encode, 32,770 trip -- probe-verified live pre-edit, 1 passed in
/// scratch/doc1499/probe.log), while a `Unary` chain pushes only a
/// `Visit` per level (the `I::Unary` arm of `render_key_prefix`, popped before the check)
/// and a 70,000-node annotated `Unary` chain encodes under
/// `max_depth: 100,000` (same probe run). The row as filed carried
/// src/canonical.rs:4216/:4040-4042/:4380-4382; live the Unary push
/// is the `I::Unary` arm of `render_key_prefix`, the length check is the
/// `render_key_exact` stack-length check, and the Array pushes are the `I::Array`
/// arm of `render_key_seq_item` (line drift since the row was filed; behaviour unchanged). The doc, the src comment, and the pins below now scope
/// the threshold and the 70k/30k instances to the `Array` fixture and
/// name the `Unary` counter-instance; the boundary and the Unary
/// encode are pinned behaviourally in r2_inf_enc_02_tests.rs. (The
/// 70,000-node annotated `Unary` encode emits 2,800,264 bytes; the
/// row's "sub-1-MiB" is the rendered key, which fits the 1 MiB
/// `KEY_BYTES` render budget, src/canonical.rs:3499-3501 -- not the
/// image.)
#[test]
fn layout_spec_scopes_the_depth_ceiling_sentence_to_the_default_path() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        flat.matches(
            "On the default path, encoding enforces the same depth ceiling the decoder does: `prepare()` passes `Limits::default().max_depth` (4096), so when the module is otherwise valid and no earlier veto fires, and no other ceiling is exceeded, a module deeper than that is refused at encode with `infinity/depth` instead of producing an image the default decoder refuses (INF-09)."
        )
        .count(),
        1,
        "layout spec section 11 must scope the depth-ceiling sentence to the default path exactly once, qualified per CAND-R2-INF-ENC-02-R3-DOC5-R1-F1-R1-F1 (row 1497)"
    );
    assert_eq!(
        flat.matches(
            "Under `encode_with_limits`, `prepare_with_limits` passes the caller's `max_depth` instead, so the ceiling is the caller's: when the module is otherwise valid and no earlier veto fires, and no other ceiling is exceeded, a module deeper than the caller's ceiling is refused at encode with `infinity/depth`, and a module whose post-promotion depth is within the caller's ceiling but deeper than 4096 still encodes even though the default decoder refuses it."
        )
        .count(),
        1,
        "layout spec section 11 must name the caller's max_depth ceiling under encode_with_limits exactly once, qualified per CAND-R2-INF-ENC-02-R3-DOC5-R1-F1 (row 1365) and CAND-R2-INF-ENC-02-R3-DOC5-R1-F2 (row 1366)"
    );
    assert_eq!(
        flat.matches(
            "That still-encodes half has one fixed-budget exception: the pass's fixed render-stack valve (below) caps retained `RenderAction` entries, not levels of depth, so whether an annotated subject trips it depends on the subject's shape -- a nested single-element `Array` chain retains about two entries per level and trips the valve past about 32,768 levels (a 32,769-level chain encodes, a 32,770-level chain trips), and is refused with `infinity/limit` (kind \"annotation key render stack\") even though its depth is inside the caller's ceiling."
        )
        .count(),
        1,
        "layout spec section 11 must name the render-stack-valve exception to the still-encodes half exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2, row 1366; scoped to the Array fixture per CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F1, row 1499)"
    );
    assert_eq!(
        flat.matches(
            "The pass has a second fixed budget besides the work budget: the render-stack valve (`MAX_RENDER_STACK`, 65,536 entries) in `render_key_exact` (src/canonical.rs)."
        )
        .count(),
        1,
        "layout spec section 11 must document the 65,536-entry render-stack valve exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2, row 1366)"
    );
    assert_eq!(
        flat.matches(
            "The valve refuses a render whose retained stack passes 65,536 entries: a nested single-element `Array` chain retains about two entries per level of depth, so such a chain deeper than about 32,768 levels trips the valve and is refused with `infinity/limit` (kind \"annotation key render stack\", limit 65,536) however high the caller's `max_depth` is -- raising `Limits` does not raise it. A `Unary` chain, by contrast, retains almost no entries per level -- each `Unary` pushes only a `Visit` for its operand, popped before the length check -- so a 70,000-deep annotated `Unary` chain encodes under the same ceiling."
        )
        .count(),
        1,
        "layout spec section 11 must state the render-stack valve refusal and its independence from Limits exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2, row 1366; scoped to the Array fixture per CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F1, row 1499)"
    );
    assert_eq!(
        flat.matches(
            "A 70,000-deep annotated `Array` chain under `max_depth: 100,000` is refused this way, while the same chain unannotated, and a 30,000-deep annotated `Array` chain, both encode."
        )
        .count(),
        1,
        "layout spec section 11 must name the 70k/30k render-stack instances exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2, row 1366; scoped to the Array fixture per CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F1, row 1499)"
    );
    assert!(
        !flat.contains("Encoding enforces the same depth ceiling the decoder does: `prepare()` passes `Limits::default().max_depth` (4096), so a module deeper than that is refused at encode with `infinity/depth` instead of producing an image the default decoder refuses (INF-09)."),
        "layout spec section 11 must not restate the old unscoped depth-ceiling sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F3)"
    );
    assert!(
        !flat.contains("Encoding enforces the same depth ceiling the decoder does"),
        "layout spec section 11 must not restate the old unscoped depth-ceiling stem (CAND-R2-INF-ENC-02-R3-DOC5-R1-F3)"
    );
    // CAND-R2-INF-ENC-02-R3-DOC5-R1-F1-R1-F1-R1-F1 (LOW, row 1510): the
    // pre-1497 sentence is the lowercase, unqualified form of the
    // corrected default-path sentence -- the same words minus the
    // row-1308 qualifier -- so it coexists with the corrected sentence
    // without tripping the count-1 positive assertion or the capital-E
    // negative pins above. Reject the complete pre-1497 sentence here,
    // so re-adding it beside the corrected wording fails this gate.
    // The corrected sentence cannot trip this pin: the qualifier breaks
    // the contiguity (verified live pre-edit: the pre-1497 string is
    // not a substring of the corrected string).
    assert!(
        !flat.contains("On the default path, encoding enforces the same depth ceiling the decoder does: `prepare()` passes `Limits::default().max_depth` (4096), so a module deeper than that is refused at encode with `infinity/depth` instead of producing an image the default decoder refuses (INF-09)."),
        "layout spec section 11 must not restate the pre-1497 unqualified default-path depth-ceiling sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F1-R1-F1-R1-F1, row 1510)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F5-R1-F1 (LOW, row 1501): the CHANGELOG
/// INF-09 bullet stated the 4096/4097 depth boundary without path scope --
/// "A module at depth 4096 still encodes, validates and decodes; depth
/// 4097 is the first refusal." As a universal claim it is false: row
/// 1368's regression test (tests/inf09_depth_tests.rs:200-265,
/// `raised_depth_encode_of_a_5001_deep_chain_round_trips_only_with_raised_decode`)
/// proves `encode_with_limits(chain(5001), max_depth 8192)` returns Ok,
/// so "depth 4097 is the first refusal" holds only on the default path.
/// The sentence sits in a paragraph the row-1369 site 1 opens with "On
/// the default path", so scope may be inherited, but the sentence itself
/// carried no qualifier. It is now scoped the same way as row 1369
/// (default path + caller ceiling under `encode_with_limits`), and both
/// halves are pinned here, exactly once each over the INF-09 changelog
/// block (the bullet "- **Encode refuses modules deeper than the
/// decoder's ceiling (INF-09).**" to the next "- **" bullet), so a reword
/// that drops the scoping fails the gate. The negative pin below asserts
/// the old unscoped sentence is absent; its capital-A stem is deliberate
/// -- the live scoped sentence reads "On the default path, a module at
/// ..." (lowercase), so it must not trip the pin. No production-code
/// behaviour change: CHANGELOG wording + this pin only; the behaviour is
/// already pinned by the row-1368 regression test.
#[test]
fn changelog_inf09_block_scopes_the_4096_4097_boundary_to_the_default_path() {
    let changelog = fs::read_to_string(repo_path("CHANGELOG.md")).expect("CHANGELOG.md exists");
    let start = changelog
        .find("- **Encode refuses modules deeper than the decoder's ceiling (INF-09).**")
        .expect("changelog must carry the INF-09 bullet");
    let block = &changelog[start..];
    let end = block[1..]
        .find("\n- **")
        .map(|i| i + 1)
        .expect("an INF-10 bullet bounds the INF-09 block");
    let block = &block[..end];
    let flat = block.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        flat.matches(
            "On the default path, a module at depth 4096 still encodes, validates and decodes; depth 4097 is the first refusal."
        )
        .count(),
        1,
        "CHANGELOG INF-09 block must scope the 4096/4097 boundary sentence to the default path exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F5-R1-F1, row 1501)"
    );
    assert_eq!(
        flat.matches(
            "Under `encode_with_limits`, a module whose post-promotion depth is within the caller's ceiling but deeper than 4096 can still encode even though the default decoder refuses it."
        )
        .count(),
        1,
        "CHANGELOG INF-09 block must name the caller-ceiling half under encode_with_limits exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F5-R1-F1, row 1501)"
    );
    assert!(
        !flat.contains("A module at depth 4096 still encodes, validates and decodes; depth 4097 is the first refusal."),
        "CHANGELOG INF-09 block must not restate the old unscoped 4096/4097 boundary sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F5-R1-F1, row 1501)"
    );
    assert!(
        !flat.contains("still encodes even though the default decoder refuses it"),
        "CHANGELOG INF-09 block must not restate the old unqualified caller-ceiling sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F5-R1-F1-R1-F1, row 1515)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F2 (LOW, row 1500): the
/// `content_key_with` paragraph (src/canonical.rs, doc block above
/// `fn content_key_with`) said depth is bounded by `prepare()` at
/// `Limits::default().max_depth` (4096) and "the key never sees a
/// deeper subtree" -- but `content_key_with` is also reached through
/// `prepare_with_limits`, which passes the caller's ceiling
/// (`prepare_with_limits`, src/canonical.rs:587; the combined-depth
/// check at :764; `encode_with_limits` calls it at
/// src/encode.rs:195), and the 70,000-deep annotated `Unary` chain
/// encodes under `max_depth: 100,000` (row 1499,
/// `r2_inf_enc02_annotated_unary_70k_chain_at_raised_ceiling_encodes`),
/// so the key does see a subtree far deeper than 4096 there. The
/// paragraph now qualifies the 4096 bound as the default path, states
/// the caller's ceiling under `prepare_with_limits`, and names the
/// separate shape-dependent render-stack valve. Line drift since the
/// row was filed: the stale paragraph was live at :3461-3470 pre-edit
/// (the row said :3454-3457, which then held the historical old-key
/// sentence), and the corrected render comment was live at :4025-4044
/// pre-edit (the row said :4026-4031); this edit adds 8 lines to the
/// paragraph, so sites after it shift +8. The pin slices the
/// contiguous `///` block immediately preceding `fn content_key_with`
/// (row-1373 pattern), so a moved or re-qualified copy elsewhere
/// cannot satisfy it.
#[test]
fn content_key_with_paragraph_scopes_the_4096_depth_bound_to_the_default_path() {
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let lines: Vec<&str> = canonical.lines().collect();
    let fn_idx = lines
        .iter()
        .position(|line| line.trim_start() == "fn content_key_with(")
        .expect("src/canonical.rs has a `fn content_key_with`");
    let mut block_end = fn_idx;
    while block_end > 0 && lines[block_end - 1].trim_start().starts_with("#[") {
        block_end -= 1;
    }
    let mut block_start = block_end;
    while block_start > 0 && lines[block_start - 1].trim_start().starts_with("///") {
        block_start -= 1;
    }
    let block = lines[block_start..block_end].join("\n");
    let bflat = block
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        bflat.matches(
            "On the default path, depth is bounded upstream by `prepare()`, which validates the module at `Limits::default().max_depth` (4096, INF-09) before the order is derived, so on that path the key never sees a deeper subtree"
        )
        .count(),
        1,
        "the `content_key_with` doc block must scope the 4096 depth bound to the default path exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F2; row 1500)"
    );
    assert_eq!(
        bflat.matches(
            "but under `prepare_with_limits` the ceiling is the caller's `max_depth` (R2-INF-ENC-02), so the key does see deeper subtrees there: a 70,000-deep annotated `Unary` chain encodes under `max_depth: 100,000` (rows 1499, 1500)."
        )
        .count(),
        1,
        "the `content_key_with` doc block must state the caller's max_depth ceiling under prepare_with_limits exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F2; row 1500)"
    );
    assert_eq!(
        bflat.matches(
            "A deeper subject is still refused by the separate shape-dependent render-stack valve (`MAX_RENDER_STACK`, `render_key_exact`): an annotated single-element `Array` chain trips it past about 32,768 levels however high the caller's `max_depth` is."
        )
        .count(),
        1,
        "the `content_key_with` doc block must name the shape-dependent render-stack valve refusal exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F2; row 1500)"
    );
    assert!(
        !bflat.contains("derived, so the key never sees a deeper subtree"),
        "the `content_key_with` doc block must not restate the old unqualified depth-bound sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F2; row 1500)"
    );
    let cflat = canonical
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        cflat.matches(
            "On the default path, depth is bounded upstream by `prepare()`, which validates the module at `Limits::default().max_depth` (4096, INF-09) before the order is derived, so on that path the key never sees a deeper subtree"
        )
        .count(),
        1,
        "src/canonical.rs must state the default-path-scoped 4096 depth bound exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F2; row 1500)"
    );
    assert!(
        !cflat.contains("derived, so the key never sees a deeper subtree"),
        "src/canonical.rs must not restate the old unqualified depth-bound sentence anywhere (CAND-R2-INF-ENC-02-R3-DOC5-R1-F2-R1-F2; row 1500)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F1 (LOW, row 1503): the inf15
/// header prose (tests/inf15_stack_tests.rs:34-35) stated 4096 as THE
/// ceiling without default-path scope -- "at the real ceiling: a chain
/// past 4096 nodes is refused cleanly with `infinity/depth`, in debug,
/// instead of aborting". As a universal claim it is false: row 1368's
/// regression test (tests/inf09_depth_tests.rs:200-265,
/// `raised_depth_encode_of_a_5001_deep_chain_round_trips_only_with_raised_decode`)
/// proves `encode_with_limits(chain(5001), max_depth 8192)` returns Ok,
/// so a chain past 4096 is not refused for depth when the caller's
/// ceiling admits it. The sentence is now scoped the same way as rows
/// 1370/1371/1500/1501 (default path + caller ceiling under
/// `encode_with_limits`), and both halves are pinned here, exactly once
/// each over the header `//!` block (file top to the first non-`//!`
/// line), so a reword that drops the scoping fails the gate. The
/// negative pin below asserts the old unscoped stem is absent; its "at
/// the real ceiling" stem is deliberate -- the live scoped sentence
/// uses the em-dash ("on the default path" + em-dash + "at the default
/// ceiling: ...", written as `\u{2014}` in the asserts below), so it
/// must not trip the pin. No production-code behaviour change: header prose + this pin
/// only; the behaviour is already pinned by the row-1368 regression
/// test (raised encode) and `annotated_chain_past_the_ceiling_is_refused_cleanly`
/// (default-path refusal, tests/inf15_stack_tests.rs:120-129).
#[test]
fn inf15_header_scopes_the_4096_refusal_to_the_default_path() {
    let inf15 = fs::read_to_string(repo_path("tests/inf15_stack_tests.rs"))
        .expect("tests/inf15_stack_tests.rs exists");
    let lines: Vec<&str> = inf15.lines().collect();
    let mut block_end = 0;
    while block_end < lines.len() && lines[block_end].trim_start().starts_with("//!") {
        block_end += 1;
    }
    assert!(
        block_end > 0,
        "tests/inf15_stack_tests.rs must open with a `//!` header block"
    );
    let block = lines[..block_end].join("\n");
    let bflat = block
        .replace("//!", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        bflat.matches(
            "on the default path \u{2014} at the default ceiling: a chain past 4096 nodes is refused cleanly with `infinity/depth`, in debug, instead of aborting."
        )
        .count(),
        1,
        "the inf15 header must scope the 4096 refusal to the default path exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F1; row 1503)"
    );
    assert_eq!(
        bflat.matches(
            "Under `encode_with_limits` the ceiling is the caller's `max_depth`, so a chain past 4096 is not refused for depth when the caller's ceiling admits it (row 1368: `encode_with_limits(chain(5001), `max_depth: 8192)` returns Ok)."
        )
        .count(),
        1,
        "the inf15 header must name the caller ceiling under encode_with_limits exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F1; row 1503)"
    );
    assert!(
        !bflat.contains("at the real ceiling: a chain past 4096 nodes is refused"),
        "the inf15 header must not restate the old unscoped 4096 refusal sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F1; row 1503)"
    );
    let cflat = inf15
        .replace("//!", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        cflat.matches(
            "on the default path \u{2014} at the default ceiling: a chain past 4096 nodes is refused cleanly with `infinity/depth`, in debug, instead of aborting."
        )
        .count(),
        1,
        "tests/inf15_stack_tests.rs must state the default-path-scoped 4096 refusal exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F1; row 1503)"
    );
    assert!(
        !cflat.contains("at the real ceiling: a chain past 4096 nodes is refused"),
        "tests/inf15_stack_tests.rs must not restate the old unscoped 4096 refusal sentence anywhere (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F1; row 1503)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F2 (LOW, row 1504): the inf15
/// header "Depth counting" paragraph (tests/inf15_stack_tests.rs:45-49)
/// stated "the ceiling" / "the first refusal" without default-path scope
/// -- "so audit-depth 4095 here is INF-09's depth-4096 chain -- the last
/// depth the ceiling allows -- and audit-depth 4096 is the first refusal".
/// As a universal claim both halves are false: row 1368's regression test
/// (tests/inf09_depth_tests.rs:200-265,
/// `raised_depth_encode_of_a_5001_deep_chain_round_trips_only_with_raised_decode`,
/// fn :201, chain(5001) :209, max_depth 8192 :211) proves
/// `encode_with_limits(chain(5001), max_depth 8192)` returns Ok, so under a
/// raised caller ceiling audit-depth 4095 is not the last depth allowed and
/// audit-depth 4096 is not the first refusal. The sentences are now scoped
/// the same way as rows 1370/1371/1500/1501/1503 (default ceiling + default
/// path, caller ceiling under `encode_with_limits`), and both halves are
/// pinned here, exactly once each over the header `//!` block (file top to
/// the first non-`//!` line) and once over the whole file, so a reword that
/// drops the scoping fails the gate. The negative pins below are
/// header-block-only, deliberately: they pin the header prose, not the
/// test-body comments. The test-body comments at
/// tests/inf15_stack_tests.rs:110, :122 and :149 are scoped to the default
/// path too (row 1520), in shorter phrasing that does not reproduce the
/// header sentences, so the whole-file count==1 pins still hold. No
/// behaviour change: header prose + this pin only; the behaviour is already
/// pinned by the row-1368 regression test (raised encode) and
/// `annotated_chain_past_the_ceiling_is_refused_cleanly`
/// (default-path refusal, tests/inf15_stack_tests.rs:121-129).
#[test]
fn inf15_header_scopes_the_depth_counting_boundaries_to_the_default_path() {
    let inf15 = fs::read_to_string(repo_path("tests/inf15_stack_tests.rs"))
        .expect("tests/inf15_stack_tests.rs exists");
    let lines: Vec<&str> = inf15.lines().collect();
    let mut block_end = 0;
    while block_end < lines.len() && lines[block_end].trim_start().starts_with("//!") {
        block_end += 1;
    }
    assert!(
        block_end > 0,
        "tests/inf15_stack_tests.rs must open with a `//!` header block"
    );
    let block = lines[..block_end].join("\n");
    let bflat = block
        .replace("//!", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        bflat.matches(
            "so audit-depth 4095 here is INF-09's depth-4096 chain \u{2014} the last depth the default ceiling allows \u{2014} and audit-depth 4096 is the first refusal on the default path."
        )
        .count(),
        1,
        "the inf15 header must scope the depth-counting last-allowed depth to the default ceiling exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F2; row 1504)"
    );
    assert_eq!(
        bflat.matches(
            "Under `encode_with_limits` the caller's `max_depth` is the ceiling instead, so neither boundary holds there (row 1368: a 5001-deep chain encodes at `max_depth: 8192`)."
        )
        .count(),
        1,
        "the inf15 header must name the caller ceiling under encode_with_limits in the depth-counting paragraph exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F2; row 1504)"
    );
    assert!(
        !bflat.contains("the last depth the ceiling allows"),
        "the inf15 header must not restate the old unscoped last-depth sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F2; row 1504)"
    );
    assert!(
        !bflat.contains("is the first refusal."),
        "the inf15 header must not restate the old unscoped first-refusal sentence (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F2; row 1504)"
    );
    let cflat = inf15
        .replace("//!", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        cflat.matches(
            "so audit-depth 4095 here is INF-09's depth-4096 chain \u{2014} the last depth the default ceiling allows \u{2014} and audit-depth 4096 is the first refusal on the default path."
        )
        .count(),
        1,
        "tests/inf15_stack_tests.rs must state the default-path-scoped depth-counting boundaries exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F2; row 1504)"
    );
    assert_eq!(
        cflat.matches(
            "Under `encode_with_limits` the caller's `max_depth` is the ceiling instead, so neither boundary holds there (row 1368: a 5001-deep chain encodes at `max_depth: 8192`)."
        )
        .count(),
        1,
        "tests/inf15_stack_tests.rs must state the caller ceiling in the depth-counting paragraph exactly once (CAND-R2-INF-ENC-02-R3-DOC5-R1-F6-R1-F2; row 1504)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC6 (LOW, row 1314): the `Limits` summary line
/// in `src/layout.rs:436` -- "Shared encode/decode limits, applied at
/// encode and to every untrusted buffer." -- was filed as needing a
/// qualification ("the decoded-bytes mirror has three documented
/// omissions") because, pre-1307, the encode-side mirror omitted three
/// slot classes. Row 1307 has since landed (main d9ea76e): the mirror is
/// closed by the Array, Interpolate, and SchemaField type-enum slot arms
/// (`src/canonical.rs:1581-1587`, `:1602-1610`, `:1634-1647`), and the
/// row's own condition ("when row 1307 lands, REMOVE the qualification")
/// has occurred -- so the line needs NO qualification and is exactly true
/// as written. This pin asserts the sentence exactly once (flattened,
/// `///` markers stripped, same pattern as the row-1309 canonical.rs
/// pins) and, in the same test, that the mirror-closure sentence at
/// `src/canonical.rs:1538-1541` is present, so the pin's truth-condition
/// (the closed mirror) is visible in the test, not just prose. The three
/// arms themselves are NOT re-pinned here: row 1309's
/// `prepared_decoded_budget_mirror_is_closed` already pins them.
/// (Step-zero probe, row 1314 record: an Array of 500,000 `Null` children
/// under `max_decoded_bytes: 1 MiB` is refused at encode with kind
/// "decoded bytes", limit 1 MiB, and `decode_with` refuses it too.)
#[test]
fn layout_rs_limits_summary_line_is_exactly_true_post_1307() {
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let flat = layout
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        flat.matches(
            "Shared encode/decode limits, applied at encode and to every untrusted buffer."
        )
        .count(),
        1,
        "src/layout.rs must state the Limits summary line exactly once (CAND-R2-INF-ENC-02-R3-DOC6)"
    );
    let canonical =
        fs::read_to_string(repo_path("src/canonical.rs")).expect("src/canonical.rs exists");
    let cflat = canonical
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // Belt-and-braces, deliberate (CAND-R2-INF-ENC-02-R3-DOC6-R1-F3, row 1375):
    // this full sentence duplicates the row-1309 pins by design -- its prefix
    // is pinned by `prepared_decoded_budget_mirror_is_closed` (:4004-4009) and
    // its parenthetical by `mirror_closure_attribution_is_pinned_in_all_four_locations`
    // via MIRROR_CLOSURE_BUDGET_SENTENCE (:5260, :5359-5365) -- so the pin's
    // truth-condition (the closed mirror) stays visible in this test. The one
    // property asserted here and nowhere else is that the two halves stand
    // adjacent in a single sentence somewhere in the flattened whole file
    // `src/canonical.rs` (the `cflat` search below), not inside any doc
    // block. The doc-block location is pinned separately by the
    // doc-block-sliced assertion below it (row 1507): the sentence lives in
    // the `check_prepared_decoded_budget` doc block.
    assert!(
        cflat.contains(
            "is mirrored here over `Prepared`, term for term with `decode::check_decoded_budget` (CAND-R2-INF-ENC-02-R3-MIRROR-01, row 1307, closed the mirror by adding the Array, Interpolate, and SchemaField type-enum slot arms)"
        ),
        "src/canonical.rs must state the closed-mirror sentence that makes the Limits summary line exactly true (CAND-R2-INF-ENC-02-R3-DOC6)"
    );
    // Row 1507 (CAND-R2-INF-ENC-02-R3-DOC6-R1-F3-R1-F1, LOW): the `cflat`
    // pin above proves adjacency somewhere in the flattened file, so a
    // maintainer could move the complete sentence elsewhere while leaving a
    // standalone parenthetical in this doc block and every pin above would
    // stay green. Pin the full sentence, prefix and parenthetical adjacent,
    // inside the `check_prepared_decoded_budget` doc-block slice, so that
    // move fails this test.
    let budget_flat = flatten_doc(doc_block_before(&canonical, MIRROR_CLOSURE_BUDGET_ANCHOR));
    assert_eq!(
        budget_flat
            .matches("is mirrored here over `Prepared`, term for term with `decode::check_decoded_budget` (CAND-R2-INF-ENC-02-R3-MIRROR-01, row 1307, closed the mirror by adding the Array, Interpolate, and SchemaField type-enum slot arms)")
            .count(),
        1,
        "src/canonical.rs must state the closed-mirror sentence, prefix and parenthetical adjacent, inside the `check_prepared_decoded_budget` doc block exactly once (CAND-R2-INF-ENC-02-R3-DOC6-R1-F3, row 1375; row 1507)"
    );
    // Row 1373 (CAND-R2-INF-ENC-02-R3-DOC6-R1-F1, LOW): the whole-file count
    // above stays 1 when the summary sentence is qualified inside the `Limits`
    // doc or moved into a `//` comment elsewhere, so it cannot pin the doc
    // itself. Slice the contiguous `///` block immediately preceding
    // `pub struct Limits` and pin the sentence inside that block.
    let layout_lines: Vec<&str> = layout.lines().collect();
    let limits_idx = layout_lines
        .iter()
        .position(|line| line.trim_start() == "pub struct Limits {")
        .expect("src/layout.rs has a `pub struct Limits`");
    // Walk back over attribute lines (`#[derive(...)]`) to the doc block.
    let mut block_end = limits_idx;
    while block_end > 0 && layout_lines[block_end - 1].trim_start().starts_with("#[") {
        block_end -= 1;
    }
    let mut block_start = block_end;
    while block_start > 0
        && layout_lines[block_start - 1]
            .trim_start()
            .starts_with("///")
    {
        block_start -= 1;
    }
    let block = layout_lines[block_start..block_end].join("\n");
    let bflat = block
        .replace("///", " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        bflat.matches(
            "Shared encode/decode limits, applied at encode and to every untrusted buffer."
        )
        .count(),
        1,
        "the Limits doc block itself (src/layout.rs, immediately above `pub struct Limits`) must state the summary line exactly once (CAND-R2-INF-ENC-02-R3-DOC6-R1-F1)"
    );
    for forbidden in [
        "three documented omissions",
        "except for three slot classes",
        "closing the mirror is a follow-up",
    ] {
        assert!(
            !bflat.contains(forbidden),
            "the Limits doc block must not carry the qualification {:?} (CAND-R2-INF-ENC-02-R3-DOC6-R1-F1)",
            forbidden
        );
    }
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R2-F2 (row 1346, LOW):
/// the canonical-proof decode-leg sentence in docs/spec/layout.md section 11
/// (:1117-1120) said the proof's "decode leg is bounded by
/// `max_decoded_bytes`", omitting the node arena: `validate_canonical`
/// (src/validate.rs:3531) reaches `decode_validated` through `Validated::new`
/// (src/validate.rs:171), which allocates the arena
/// (`Vec::with_capacity(count as usize)`, src/decode.rs:93-96). Both source
/// docs already say "plus the node arena" (src/layout.rs:489-491,
/// src/decode.rs:195-197), so the spec understated the proof's decode-leg
/// memory and was internally inconsistent with them. The corrected wording
/// is pinned here, exactly once over the section-11 slice (flattened, so the
/// pin is on the words, not the line breaks), with a negative pin on the
/// stale arena-less wording. The sentence was previously UNPINNED: on
/// main@029fee9 no doc_gate hit exists for "decode+encode", "not in this
/// budget", "proof's decode", or "re-encodes the module" -- the :827/:3179
/// hits are the row-1316 comment and the row-1341 validate/view pins for the
/// :1101 sentence, a different paragraph -- so this is a NEW test fn, not a
/// pin in a "same test" that does not exist. Do NOT touch
/// src/decode.rs:195-197: that rustdoc is the row-1453 MEDIUM's territory;
/// it is cited here, never edited.
#[test]
fn layout_spec_states_the_proof_decode_leg_is_bounded_by_max_decoded_bytes_plus_the_node_arena() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        flat.matches(
            "its decode leg is bounded by `max_decoded_bytes` plus the node arena"
        )
        .count(),
        1,
        "layout spec section 11 must bound the canonical proof's decode leg by `max_decoded_bytes` plus the node arena exactly once (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R2-F2; row 1346)"
    );
    assert!(
        !flat.contains("its decode leg is bounded by `max_decoded_bytes` and its encode leg"),
        "layout spec section 11 must not state the stale arena-less decode-leg bound (CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R2-F2; row 1346)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC7-R1-F1 (row 1381, LOW): the identical stale
/// mislabel row 1316 corrected in docs/spec/layout.md:818 lived on in the
/// public API docs: the `DecodeOpts::verify_canonical` field doc
/// (src/layout.rs:766-767) said the re-encoded image is "bounded by
/// `Limits::max_decoded_bytes` (INF-01)". The code agrees with the spec fix:
/// the proof re-encodes via src/validate.rs:179-193 and `exact_image_size`
/// (src/encode.rs:662) refuses past `limits.max_total_bytes`
/// (src/encode.rs:401, :413), so the ceiling is `max_total_bytes` (1 GiB
/// default), not `max_decoded_bytes` (256 MiB default) -- an embedder sizing
/// the proof from the API docs could under-provision by 4x. Row 1316's
/// `layout_spec_bounds_the_re_encoded_image_by_max_total_bytes` pins the spec
/// sentence only; nothing pinned the field doc. This test pins the field doc
/// itself: slice the contiguous `///` block immediately above
/// `pub verify_canonical: bool,` with `doc_block_before` and flatten it, so
/// the pin is on the words, not the line breaks. The positive fragment is
/// scoped to THIS sentence -- a whole-file negative on `max_decoded_bytes`
/// would fail: the token occurs on ten lines in src/layout.rs (twelve
/// occurrences), all legitimate except the :767 target -- and the :773
/// clause ("`max_decoded_bytes` alone does not bound the proof") is asserted
/// present, proving the negative does not overreach it. A NEW test, not an
/// extension of `layout_rs_limits_summary_line_is_exactly_true_post_1307`
/// (:6565): that test pins the `Limits` summary line, a different finding.
#[test]
fn verify_canonical_field_doc_bounds_reencoded_image_by_max_total_bytes() {
    let layout = fs::read_to_string(repo_path("src/layout.rs")).expect("src/layout.rs exists");
    let flat = flatten_doc(doc_block_before(&layout, "pub verify_canonical: bool,"));
    assert_eq!(
        flat.matches("the re-encoded image itself is bounded by `Limits::max_total_bytes`")
            .count(),
        1,
        "src/layout.rs `DecodeOpts::verify_canonical` field doc must bound the re-encoded image by `Limits::max_total_bytes` exactly once (CAND-R2-INF-ENC-02-R3-DOC7-R1-F1; row 1381)"
    );
    assert!(
        !flat.contains("the re-encoded image itself is bounded by `Limits::max_decoded_bytes`"),
        "src/layout.rs `DecodeOpts::verify_canonical` field doc must not state the stale mislabel bounding the re-encoded image by `Limits::max_decoded_bytes` (CAND-R2-INF-ENC-02-R3-DOC7-R1-F1; row 1381)"
    );
    assert!(
        flat.contains("`max_decoded_bytes` alone does not bound the proof"),
        "src/layout.rs `DecodeOpts::verify_canonical` field doc must keep the true clause that `max_decoded_bytes` alone does not bound the proof (CAND-R2-INF-ENC-02-R3-DOC7-R1-F1; row 1381)"
    );
}

/// CAND-R2-INF-ENC-02-R3-DOC7-R1-F2 (row 1382, LOW): section 11 still denied
/// the second image the corrected sentence now bounds (row 1316 formal
/// review, finding 2, LOW, verified live by F2): docs/spec/layout.md:1119-1123
/// said the proof's "encode leg re-encodes the module, which can spend up to
/// ~64 MiB of retained parts and ~80 MiB of key work proving a ~1 MiB image
/// (section 6.1) -- not a second image of about the input size." The code builds a
/// full second image (src/validate.rs:179 `let mut image = Vec::new();`,
/// src/encode.rs:662 `exact_image_size(...)` refuses past
/// `limits.max_total_bytes` at :401/:413) and the crate's own rustdoc says so
/// (src/layout.rs:524-525: "its encode leg builds a second image of about the
/// input size"). After the row 1316 correction that image is bounded by
/// `max_total_bytes` (1 GiB default), not `max_decoded_bytes`. As written,
/// section 11 capped the proof's out-of-`max_working_bytes` encode cost at the
/// 144 MiB key-work envelope and contradicted section 6.1; it understated the peak by
/// up to `max_total_bytes`. The corrected wording is pinned here, exactly once
/// over the section-11 slice (flattened, so the pin is on the words, not the
/// line breaks), with a negative pin on the stale denial. The stale sentence
/// was previously UNPINNED: on main@b71fcf4a no doc_gate hit exists for
/// "second image" -- so this is a NEW test fn, not a pin in a "same test" that
/// does not exist. Do NOT disturb the row-1346 decode-leg pin
/// (`layout_spec_states_the_proof_decode_leg_is_bounded_by_max_decoded_bytes_plus_the_node_arena`)
/// or the 1378/1379/1380 pins in the same test area; this fix is additive.
#[test]
fn layout_spec_states_the_proof_encode_leg_builds_a_second_image_bounded_by_max_total_bytes() {
    let spec = fs::read_to_string(repo_path("docs/spec/layout.md")).expect("layout spec exists");
    let section = section_11(&spec);
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        flat.matches(
            "its encode leg builds a second image bounded by the caller's `Limits::max_total_bytes`"
        )
        .count(),
        1,
        "layout spec section 11 must bound the canonical proof's encode-leg second image by the caller's `Limits::max_total_bytes` exactly once (CAND-R2-INF-ENC-02-R3-DOC7-R1-F2; row 1382)"
    );
    assert!(
        !flat.contains("not a second image of about the input size"),
        "layout spec section 11 must not state the stale denial that the proof's encode leg is not a second image of about the input size (CAND-R2-INF-ENC-02-R3-DOC7-R1-F2; row 1382)"
    );
    assert!(
        flat.contains("The canonical proof's decode+encode is not in this budget"),
        "layout spec section 11 must keep the point that the canonical proof's decode+encode is not in the `max_working_bytes` budget (CAND-R2-INF-ENC-02-R3-DOC7-R1-F2; row 1382)"
    );
}

/// CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F3-R1-F3 (row 1393, LOW): the seven
/// charge-relative admission branches in `tests/decode_budget_tests.rs`
/// (`if charge > (1 << 20) { ... } else { ... }`, one per 1 MiB leg) execute
/// their `else` (admission) arm only on 32-bit targets: the derived charges
/// (1,572,864 / 1,572,868 on 64-bit) never fit 1 MiB there, and CI runs no
/// i686 job (zero `i686` lines in `.github/workflows/ci.yml`) and no
/// `cargo test` on wasm32 (the wasm job builds the library only). The
/// branches are therefore covered on 64-bit only by the manual
/// forced-predicate experiment of the commit that added them -- and a later
/// re-hard-code of the size (e.g. `size_of::<String>()` replaced by 24, or
/// 24 replaced by 12) keeps 64-bit CI green. This pin makes CI fail on a
/// re-hard-code: for EACH of the seven live sites it asserts that the
/// `let charge = ...` derivation feeding the site is derived from
/// `size_of` and contains no hard-coded size literal. The pin is on the
/// derivation STATEMENT (not the surrounding prose): the comments around
/// these sites legitimately spell out the 64-bit/32-bit numbers
/// (1,572,864, 786,432, ...) and the count literals, so a whole-region
/// "no digits" assert would false-positive. The derivation statements
/// themselves contain exactly one numeric literal -- the fixture count
/// `65_536u64` -- and the size components carry no digits at all, so after
/// stripping the `size_of::<...>()` calls, the `as u64` casts and the count
/// literal, no ASCII digit may remain. A re-hard-code (`24u64`, `24`, `12`,
/// ...) leaves a digit behind and fails this pin at the digit assert.
/// The count literal itself is pinned to `65_536u64`: a fixture re-counted
/// to another count fails this pin loudly and must update it here. The site
/// count (7) and the enclosing test fn per site are pinned too: a new
/// eighth site, or a site moved to another test, must be reviewed here
/// rather than silently escaping the pin. Row 1391's branches are
/// preserved (option (b) of the row; the re-scale option (c) would have
/// deleted them and the i686-job option (a) is blocked by the gated
/// `ci.yml` and by row 1538's wasm32 `wait-timeout` E0433).
#[test]
fn decode_budget_charge_relative_legs_derive_from_size_of() {
    let tests = fs::read_to_string(repo_path("tests/decode_budget_tests.rs"))
        .expect("decode_budget_tests.rs exists");
    let needle = "if charge > (1 << 20) {";
    let sites: Vec<usize> = tests.match_indices(needle).map(|(i, _)| i).collect();
    assert_eq!(
        sites.len(),
        7,
        "expected exactly seven charge-relative admission branches in decode_budget_tests.rs (row 1393 pins all seven); a new site must be pinned here, a removed site must drop its pin -- got {}",
        sites.len()
    );
    // Enclosing test fn per site, in file order: the enum-String test feeds
    // two sites (lenient + canonical legs), the Interpolate Expr test feeds
    // two (lenient + canonical), then one each for the Interpolate Literal
    // decode test and the two encode-mirror tests.
    let expected_fns = [
        "r2_dec03r2f1_type_enum_slots_refuse_empty_member_flood",
        "r2_dec03r2f1_type_enum_slots_refuse_empty_member_flood",
        "r2_dec03r2_interpolate_parts_refuse_expr_flood",
        "r2_dec03r2_interpolate_parts_refuse_expr_flood",
        "r2_dec03r2_interpolate_parts_refuse_empty_literal_flood",
        "r2_inf_enc02_mirror1307_interpolate_parts_encode_refuses_tight_budget",
        "r2_inf_enc02_mirror1307_type_enum_slots_encode_refuses_tight_budget",
    ];
    for (n, site) in sites.iter().enumerate() {
        let before = &tests[..*site];
        let fn_pos = before
            .rfind("\nfn ")
            .expect("each charge-relative site must sit inside a test fn");
        let name_start = fn_pos + 4;
        let name_end = before[name_start..]
            .find('(')
            .expect("the enclosing test fn name must be followed by `(`");
        let enclosing = &before[name_start..name_start + name_end];
        assert_eq!(
            enclosing, expected_fns[n],
            "charge-relative site {} must sit in its expected test fn (a move must be reviewed in this pin)",
            n + 1
        );
        let let_pos = before.rfind("let charge =").expect(
            "each charge-relative site must be fed by a `let charge =` derivation above it",
        );
        let stmt = &tests[let_pos..];
        let semi = stmt
            .find(';')
            .expect("the charge derivation must terminate with `;`");
        let derivation = &stmt[..=semi];
        assert!(
            derivation.contains("size_of::<"),
            "charge derivation feeding site {} (in {enclosing}) must derive from size_of, not a hard-coded size: {derivation}",
            n + 1
        );
        // No hard-coded size literal: strip the size_of calls, the `as u64`
        // casts and the one legitimate numeric literal (the fixture count
        // `65_536u64` -- a count, not a size); a digit left behind is a
        // hard-coded size (24, 12, 32, 16, 40, 20, 64, 56, ...).
        let mut stripped = strip_size_of_calls(derivation);
        stripped = stripped.replace(" as u64", "");
        stripped = stripped.replace("65_536u64", "");
        assert!(
            !stripped.chars().any(|c| c.is_ascii_digit()),
            "charge derivation feeding site {} (in {enclosing}) must not contain a hard-coded size literal (re-hard-coding size_of::<String>() to 24, or 24 to 12, must fail this pin): stripped derivation still contains a digit: {stripped:?} (full derivation: {derivation})",
            n + 1
        );
    }
}

/// Remove every `size_of::<T>()` call from `s` (row 1393 pin helper).
/// The span runs from `size_of::<` through the closing `>()`.
fn strip_size_of_calls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("size_of::<") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let close = after
            .find(">()")
            .expect("every size_of::<...> call must close with `>()`");
        rest = &after[close + 3..];
    }
    out.push_str(rest);
    out
}
