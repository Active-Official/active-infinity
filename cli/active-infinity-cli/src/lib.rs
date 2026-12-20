//! Production CLI for Active Infinity.
//!
//! The binary (`src/main.rs`) is a thin wrapper over [`run`]: the parser
//! and every command live here so the argument parser can be fuzzed
//! in-process (`fuzz/fuzz_targets/fuzz_cli_args.rs`, INF-POLY-05).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use active_infinity::compress::{
    compress_with_dictionary, decompress_with_dictionary, level_range, train_dictionary,
    MAX_DICTIONARY_BYTES, MAX_TRAINING_SAMPLE_BYTES,
};
use active_infinity::stream::StreamDecoder;
use active_infinity::{
    content_hash_hex, decode_with, encode, interop::from_active_source, validate_canonical,
    validate_with, DecodeOpts, Limits, Proof, SignedImage, Store, VERSION,
};
use serde_json::json;
use zeroize::Zeroize;

/// Largest Active source the CLI compiles, in bytes.
const MAX_SOURCE_BYTES: u64 = 16 << 20;
/// Largest conformance manifest, in bytes.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// Largest signing-seed file, in bytes.
const MAX_SEED_BYTES: u64 = 4 << 10;
/// Largest `bench --iterations` value.
const MAX_BENCH_ITERATIONS: usize = 1_000_000;

/// Cases one manifest may declare. A megabyte manifest can name millions of
/// files; the cap keeps a hostile pack from turning the scorecard into a bulk
/// reader.
const MAX_CONFORMANCE_CASES: usize = 4096;

/// Total case bytes one conformance run may read.
const MAX_CONFORMANCE_BYTES: u64 = 1 << 30;

/// Total bytes one bench invocation may process (iterations x input size).
const MAX_BENCH_BYTES: u64 = 8 << 30;

/// Write `bytes` to stdout, treating a closed pipe as a quiet success.
///
/// `println!` panics on a write error (R2-INF-CLI-04): Rust ignores SIGPIPE,
/// so a consumer that closes the pipe early (`decode x | head -c 20`) ended
/// with exit 101 and a panic naming `library/std/src/io/stdio.rs`, not the
/// documented exit codes 0/1/2/3. A closed stdout means the reader is gone and
/// there is nothing left to report, so the write succeeds and the process
/// exits 0. Any other write error is still reported. The SIGPIPE-handler
/// alternative is not used: this codebase forbids unsafe code (AGENTS.md,
/// `#![forbid(unsafe_code)]`), and the handler would need `unsafe` plus a
/// `libc` dependency and a `#[cfg(unix)]` gate; the helper is portable.
///
/// One helper serves both stdout writers (R2-INF-CLI-04 rework 2, F1):
/// `print_line` and `write_output`'s stdout branch. The EPIPE policy lived
/// in two places and the `write_output` copy had no fail-closed pin, so a
/// fail-open there passed every test. The write and the flush are both
/// inside the helper: a non-newline write that is only buffered would be
/// flushed by std at exit with the error discarded -- a fail-open by
/// construction.
fn write_stdout(bytes: &[u8]) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

/// Write one line to stdout; see `write_stdout` for the closed-pipe policy.
fn print_line(line: &str) -> Result<(), String> {
    write_stdout(format!("{line}\n").as_bytes())
}

/// Write an advisory note to stderr, best-effort: a failed write is swallowed.
///
/// `eprintln!` panics if the write fails (R2-INF-CLI-02-F3 rework 1,
/// CAND-R2-INF-CLI02-F3-R1-F1): with stderr passed as a read-only handle, the
/// unpinned `store get --verify` note panicked, so exit 3 was unreachable and
/// the image was not delivered (exit 101, 0 bytes on stdout). An advisory
/// note must not change the outcome, so the write error is discarded here --
/// the exit code still says what happened (3 unpinned, 0 pinned, 1 failed).
/// Every stderr note in the CLI goes through this helper: the `store get`
/// notes and the binary's error line in `main.rs` (R2-INF-CLI-02-F3 rework 1)
/// plus the encode / dict-train / bench notes and the three signing warnings
/// (CAND-R2-INF-CLI02-R1-F5, this fix). No `eprintln!` remains in the CLI.
/// A note is one line: a caller-supplied value interpolated into a note
/// must go through `escape_note_arg` first, or a newline in a path splits
/// the note and can forge a `note:` line on the same stream
/// (CAND-R2-INF-CLI02-R1-F5-R1-L6).
pub fn note_stderr(line: &str) {
    let _ = writeln!(io::stderr().lock(), "{line}");
}

/// Escape control characters in a caller-supplied value before it is
/// interpolated into a stderr note (CAND-R2-INF-CLI02-R1-F5-R1-L6).
///
/// A Unix filename may contain a newline and ESC, and a Windows filename
/// may contain DEL, so interpolating a raw path into a note lets the path
/// split the note into two lines -- the second can be a forged `note:` line
/// (the `wrote` and `benched` notes both did this pre-fix). Every C0 control,
/// DEL, and C1 control is escaped: LF/CR/TAB get their short forms, the rest
/// get `\u{xx}` (via `char::escape_unicode`). Every other character --
/// including the backslash in a Windows path and any quotes -- is left
/// byte-identical, so a note about a normal path reads exactly as before
/// (the L4 pin `stderr_notes_are_pinned_on_a_normal_handle` is unchanged
/// by this fix). Only path-derived note arguments go through here; the
/// `error:` line in `main.rs` is deliberately NOT escaped (usage errors
/// intentionally contain newlines).
fn escape_note_arg(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => escaped.extend(c.escape_unicode()),
            c => escaped.push(c),
        }
    }
    escaped
}

/// Marker error string for an unpinned `store get --verify` (R2-INF-CLI-02-F3).
///
/// `run()` returns `Err(UNPINNED_VERIFY)` for it: the image has already
/// been delivered and the advisory note is already on stderr (best-effort:
/// `note_stderr` swallows a failed write, so an unwritable stderr never
/// changes the exit code). The string
/// itself is never printed -- the binary maps it to exit code 3, so a
/// release gate checking only `$?` can tell unpinned verification from a
/// pinned-key check (exit 0). It is an `Err` rather than a widened success
/// type because the outcome type is `Result<(), String>` and the binary is
/// the only place that maps outcomes to exit codes; widening the success
/// type would churn every `Ok(())` in the CLI for one outcome.
pub const UNPINNED_VERIFY: &str = "unpinned-verify: signer not pinned";

/// Parse and run one CLI invocation.
///
/// Public so the argument parser can be fuzzed in-process
/// (`fuzz/fuzz_targets/fuzz_cli_args.rs`, INF-POLY-05); the binary is a
/// thin wrapper that maps the result to an exit code. The outcome is
/// `Ok(())` on success and an error string on failure (`usage:`-prefixed
/// for argument errors). One success is reported through `Err` instead:
/// an unpinned `store get --verify` delivers the image and prints the
/// advisory note, then returns `Err(UNPINNED_VERIFY)`; the binary maps
/// that marker to exit code 3 (see `UNPINNED_VERIFY`), so a gate checking
/// `$?` can tell it from a pinned verification (exit 0).
pub fn run(args: Vec<String>) -> Result<(), String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    match command {
        "validate" => {
            let (positional, flags) = split_args(&args[1..])?;
            check_flags(&flags, &[], "usage: validate <image.ainf>")?;
            check_positional(&positional, 1, "usage: validate <image.ainf>")?;
            let bytes = read(&positional[0])?;
            let meta = validate_with(&bytes, DecodeOpts::default())
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            print_line(&format!("ok nodes={} bytes={}", meta.nodes, bytes.len()))?;
            Ok(())
        }
        // INF-POLY-03: the shell binding surfaces `validate_canonical`
        // explicitly, matching the FFI export. `validate` already proves
        // the canonical form (INF-02); this states the requirement, so a
        // script can ask "is this image canonical?" without re-encoding.
        "validate-canonical" => {
            let (positional, flags) = split_args(&args[1..])?;
            check_flags(&flags, &[], "usage: validate-canonical <image.ainf>")?;
            check_positional(&positional, 1, "usage: validate-canonical <image.ainf>")?;
            let bytes = read(&positional[0])?;
            let meta = validate_canonical(&bytes, Limits::default())
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            print_line(&format!(
                "ok canonical nodes={} bytes={}",
                meta.nodes,
                bytes.len()
            ))?;
            Ok(())
        }
        "hash" => {
            let (positional, flags) = split_args(&args[1..])?;
            check_flags(&flags, &[], "usage: hash <image.ainf>")?;
            check_positional(&positional, 1, "usage: hash <image.ainf>")?;
            let bytes = read(&positional[0])?;
            print_line(
                &content_hash_hex(&bytes)
                    .map_err(|error| format!("{}: {}", error.code(), error))?,
            )?;
            Ok(())
        }
        "decode" => {
            let (positional, flags) = split_args(&args[1..])?;
            check_flags(&flags, &[], "usage: decode <image.ainf>")?;
            check_positional(&positional, 1, "usage: decode <image.ainf>")?;
            let bytes = read(&positional[0])?;
            validate_with(&bytes, DecodeOpts::default())
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            let module = decode_with(&bytes, DecodeOpts::default())
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            let projection = active_infinity::interop::to_redacted_json(&module)
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            print_line(&projection)?;
            Ok(())
        }
        "encode" => {
            let usage = "usage: encode <source.active> [--name NAME] [--output PATH]";
            let (positional, flags) = split_args(&args[1..])?;
            check_flags(&flags, &["--name", "--output"], usage)?;
            check_positional(&positional, 1, usage)?;
            let name = match flags.get("--name") {
                None => "module.active".to_string(),
                // A set-but-empty value is a variable that did not expand, not
                // a request for the default name.
                Some(value) if value.is_empty() => {
                    return Err("usage: --name needs a value".to_string())
                }
                Some(value) => value.clone(),
            };
            let source = read_text(&positional[0], MAX_SOURCE_BYTES)?;
            let module = from_active_source(&source, &name)
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            let image = encode(&module).map_err(|error| format!("{}: {}", error.code(), error))?;
            ensure_distinct(&positional[0], flags.get("--output").map(String::as_str))?;
            write_output(flags.get("--output").map(String::as_str), &image, None)?;
            if let Some(output) = flags.get("--output") {
                note_stderr(&format!(
                    "wrote {} ({} bytes)",
                    escape_note_arg(output),
                    image.len()
                ));
            }
            Ok(())
        }
        "stream" => stream_command(&args),
        "store" => store_command(&args),
        "dict" => dict_command(&args),
        "proof" => proof_command(&args),
        "bench" => bench_command(&args),
        "conformance" => conformance(&args),
        "help" | "--help" | "-h" => {
            check_positional(&args[1..], 0, "usage: help")?;
            print_line(&help_text())?;
            Ok(())
        }
        "version" | "--version" | "-V" => {
            check_positional(&args[1..], 0, "usage: version")?;
            print_line(&format!(
                "active-infinity-cli {} (active-infinity {})",
                env!("CARGO_PKG_VERSION"),
                active_infinity::VERSION
            ))?;
            Ok(())
        }
        "doctor" => {
            check_positional(&args[1..], 0, "usage: doctor")?;
            print_line(&format!(
                "active-infinity-cli {} (active-infinity {})",
                env!("CARGO_PKG_VERSION"),
                VERSION
            ))?;
            print_line("features: json active-core zstd signatures")?;
            print_line("exit codes: 0 success, 1 failure, 2 usage, 3 unpinned verification")?;
            Ok(())
        }
        other => Err(format!("usage: unknown command {other:?}\n{}", usage())),
    }
}

/// Feed a decoder in bounded slices.
///
/// `push_bytes` drains the frames it consumed from its buffer, and each drain
/// moves the remaining tail: feeding one big slice is quadratic in the frame
/// count (a 17 MB stream took 36 s). 64 KiB also bounds the decoder's internal
/// buffer to one chunk plus one frame.
const FEED_CHUNK: usize = 64 << 10;

fn feed(decoder: &mut StreamDecoder, bytes: &[u8]) -> active_infinity::Result<()> {
    for piece in bytes.chunks(FEED_CHUNK) {
        decoder.push_bytes(piece)?;
    }
    Ok(())
}

fn stream_command(args: &[String]) -> Result<(), String> {
    let usage = "usage: stream <stream.ains>";
    let (positional, flags) = split_args(&args[1..])?;
    check_flags(&flags, &[], usage)?;
    check_positional(&positional, 1, usage)?;
    // A stream carries a 32-byte header per frame, so a valid container is
    // larger than the image it describes. The stream ceiling leaves room for
    // the frame overhead at the smallest chunk size.
    let bytes = read_capped(Path::new(&positional[0]), stream_ceiling())?;
    let mut decoder = StreamDecoder::new();
    feed(&mut decoder, &bytes).map_err(|error| format!("{}: {}", error.code(), error))?;
    let streamed = decoder
        .finish()
        .map_err(|error| format!("{}: {}", error.code(), error))?;
    print_line(&format!(
        "ok bytes={} hash={}",
        streamed.image.len(),
        content_hash_hex(&streamed.image).map_err(|error| format!(
            "{}: {}",
            error.code(),
            error
        ))?
    ))?;
    Ok(())
}

/// The store directory from `--root`; a set-but-empty value is a usage error.
fn store_root(flags: &BTreeMap<String, String>) -> Result<String, String> {
    match flags.get("--root") {
        None => Ok(".active-store".to_string()),
        Some(value) if value.is_empty() => Err("usage: --root needs a directory".to_string()),
        Some(value) => Ok(value.clone()),
    }
}

fn store_command(args: &[String]) -> Result<(), String> {
    let usage = "usage: store put <image> [--root DIR] [--sign SEED_HEX --i-accept-argv-key-leak | --sign-file PATH [--allow-insecure-seed]]\n       store get <hash> [--root DIR] [--output PATH] [--verify] [--key PUBLIC_HEX]\n       store signature <hash> [--root DIR]";
    let (positional, flags) = split_args(&args[1..])?;
    let action = positional.first().ok_or_else(|| usage.to_string())?;
    match action.as_str() {
        "put" => {
            check_flags(
                &flags,
                &[
                    "--root",
                    "--sign",
                    "--sign-file",
                    "--i-accept-argv-key-leak",
                    "--allow-insecure-seed",
                ],
                usage,
            )?;
            check_positional(&positional, 2, usage)?;
            if flags.contains_key("--sign") && flags.contains_key("--sign-file") {
                return Err("usage: --sign and --sign-file are mutually exclusive".to_string());
            }
            // Validate every argument before the store exists: a typo must not
            // create a store directory (it may later be committed).
            let seed = signing_seed(&flags)?;
            let image = read(&positional[1])?;
            let store = Store::open(store_root(&flags)?)
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            let hash = match seed {
                Some(mut seed) => {
                    let signed = SignedImage::sign_with_seed(image, &seed);
                    seed.zeroize();
                    let signed = signed.map_err(|error| format!("{}: {error}", error.code()))?;
                    store
                        .put_signed(&signed)
                        .map_err(|error| format!("{}: {error}", error.code()))?
                }
                None => store
                    .put(&image)
                    .map_err(|error| format!("{}: {error}", error.code()))?,
            };
            print_line(&hex(&hash))?;
            Ok(())
        }
        "get" => {
            check_flags(&flags, &["--root", "--output", "--verify", "--key"], usage)?;
            check_positional(&positional, 2, usage)?;
            let hash = parse_hash(&positional[1])?;
            // A present `--key` is always parsed: an empty value is a variable
            // that did not expand, and treating it as absent would silently drop
            // the pinned signer.
            let trusted = flags
                .get("--key")
                .map(|key| parse_public_key(key))
                .transpose()?;
            let verifying = flags.contains_key("--verify");
            // R2-INF-CLI-02-F3: exactly the unpinned path -- verifying
            // without a pinned key -- whose success exits 3 (see the tail
            // of this arm), so a gate checking only `$?` can tell it from
            // a pinned verification.
            let unpinned_verify = verifying && trusted.is_none();
            if trusted.is_some() && !verifying {
                return Err("usage: --key needs --verify".to_string());
            }
            // R2-INF-CLI-03: refuse an --output inside the store root before
            // the store is even opened: `write_output`'s atomic rename would
            // replace a stored object or signature envelope with the retrieved
            // image, so a mistyped read would silently destroy store evidence.
            // Checking here also means a refusal creates no store directory.
            let root = store_root(&flags)?;
            ensure_output_outside_store(&root, flags.get("--output").map(String::as_str))?;
            // Borrowed, not moved: the root is still needed below, where
            // the `get` call site passes it to `store_get_output` for the
            // rework-1 containment re-check.
            let store = Store::open(root.as_str())
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            let image = if verifying {
                match trusted {
                    Some(public) => store
                        .get_verified_with_key(&hash, &public)
                        .map_err(|error| format!("{}: {error}", error.code()))?,
                    None => {
                        // Unpinned verification proves only that the envelope
                        // is self-consistent with its own key, not who signed
                        // it (R2-INF-CLI-02). The note on stderr says so, and
                        // the exit code says so too (R2-INF-CLI-02-F3): an
                        // unpinned verification exits 3, not 0, so a release
                        // gate checking only `$?` cannot mistake it for a
                        // pinned-key authenticity check. The note goes to
                        // stderr so the image on stdout stays clean. The note
                        // is best-effort (`note_stderr`, R2-INF-CLI-02-F3 rework 1):
                        // an unwritable stderr must not turn a delivered image
                        // into a panic.
                        let image = store
                            .get_verified(&hash, None)
                            .map_err(|error| format!("{}: {error}", error.code()))?;
                        note_stderr("note: verified self-consistent signature; signer NOT pinned — pass --key to pin the signer");
                        image
                    }
                }
            } else {
                // A signature that cannot be read is still evidence that one
                // exists: fail open only after saying so.
                match store.get_signature(&hash) {
                    Ok(Some(_)) => {
                        note_stderr("note: this object has a signature; pass --verify to require it");
                    }
                    Ok(None) => {}
                    Err(_) => note_stderr(
                        "warning: a stored signature for this object cannot be read; pass --verify to check it",
                    ),
                }
                store
                    .get(&hash)
                    .map_err(|error| format!("{}: {error}", error.code()))?
            };
            // R2-INF-CLI-03 rework 2 (F2): route through `store_get_output`
            // so the root is passed into `write_output`'s re-check -- the
            // pre-write check above ran before the store read, and it
            // resolves the not-yet-created root lexically.
            // (CAND-R2-INF-CLI03-R3-F1: this routing is NOT structurally
            // forced -- a refactor can pass `None` here, and the armed
            // success test in tests/cli_tests.rs fails if it does (row 1266
            // probe P2: the armed arm refuses with the seam error). The
            // wiring is pinned by the run()-level seam test, not by this call.)
            store_get_output(
                root.as_str(),
                flags.get("--output").map(String::as_str),
                &image,
            )?;
            // R2-INF-CLI-02-F3: the image is delivered and the note is on
            // stderr (best-effort), but exit 0 would let a gate checking only `$?`
            // mistake this for a pinned-key check, so report the weaker
            // guarantee with the distinct exit code (3, `UNPINNED_VERIFY`).
            // Pinned verification still exits 0; a failed verification
            // still exits 1 with `infinity/signature`.
            if unpinned_verify {
                return Err(UNPINNED_VERIFY.to_string());
            }
            Ok(())
        }
        "signature" => {
            check_flags(&flags, &["--root"], usage)?;
            check_positional(&positional, 2, usage)?;
            let hash = parse_hash(&positional[1])?;
            let store = Store::open(store_root(&flags)?)
                .map_err(|error| format!("{}: {}", error.code(), error))?;
            let signed = store
                .get_signature(&hash)
                .map_err(|error| format!("{}: {error}", error.code()))?
                .ok_or_else(|| {
                    format!("infinity/signature: no signature stored for {}", hex(&hash))
                })?;
            let content = signed
                .content_hash()
                .map_err(|error| format!("{}: {error}", error.code()))?;
            print_line(&format!("key {}", hex(&signed.public_key)))?;
            print_line(&format!("hash {}", hex(&content)))?;
            Ok(())
        }
        other => Err(format!("usage: unknown store action {other}\n{usage}")),
    }
}

/// Split `--flag value` pairs from positionals.
///
/// `--decompress` and `--verify` are booleans; every other flag takes a value,
/// and a flag at the end (or followed by another flag) is a usage error instead
/// of a silently empty value. A repeated flag is refused so a caller cannot
/// smuggle a second value past a check.
fn split_args(args: &[String]) -> Result<(Vec<String>, BTreeMap<String, String>), String> {
    let mut positional = Vec::new();
    let mut flags = BTreeMap::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if let Some(name) = arg.strip_prefix("--") {
            let key = format!("--{name}");
            if flags.contains_key(&key) {
                return Err(format!("usage: duplicate flag {key}"));
            }
            let boolean = key == "--decompress"
                || key == "--verify"
                || key == "--i-accept-argv-key-leak"
                || key == "--allow-insecure-seed";
            if !boolean {
                match args.get(index + 1) {
                    Some(value) if !value.starts_with("--") => {
                        flags.insert(key, value.clone());
                        index += 2;
                        continue;
                    }
                    _ => return Err(format!("usage: {key} needs a value")),
                }
            }
            flags.insert(key, String::new());
        } else {
            positional.push(arg.clone());
        }
        index += 1;
    }
    Ok((positional, flags))
}

fn check_flags(
    flags: &BTreeMap<String, String>,
    allowed: &[&str],
    usage: &str,
) -> Result<(), String> {
    for key in flags.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("usage: unknown flag {key}\n{usage}"));
        }
    }
    Ok(())
}

fn check_positional(positional: &[String], expected: usize, usage: &str) -> Result<(), String> {
    if positional.len() != expected {
        return Err(format!(
            "usage: expected {expected} argument(s), found {}\n{usage}",
            positional.len()
        ));
    }
    Ok(())
}

fn flag_signed(flags: &BTreeMap<String, String>, name: &str) -> Result<Option<i64>, String> {
    match flags.get(name) {
        None => Ok(None),
        Some(value) if value.is_empty() => Err(format!("usage: {name} needs a value")),
        Some(value) => value
            .parse::<i64>()
            .map(Some)
            .map_err(|_| format!("usage: {name} expects a number")),
    }
}

fn flag_number(
    flags: &BTreeMap<String, String>,
    name: &str,
    default: usize,
) -> Result<usize, String> {
    match flag_signed(flags, name)? {
        None => Ok(default),
        Some(value) if value < 0 => Err(format!("usage: {name} must not be negative")),
        Some(value) => usize::try_from(value).map_err(|_| format!("usage: {name} is too large")),
    }
}

/// Read `--schema`, refusing a set-but-empty value.
///
/// An empty path would otherwise disable schema validation silently: `issue`
/// would emit `schema_hash: null` and `verify` would stop requiring the
/// companion the operator meant to enforce.
fn schema_arg(flags: &BTreeMap<String, String>) -> Result<Option<Vec<u8>>, String> {
    match flags.get("--schema") {
        None => Ok(None),
        Some(path) if path.is_empty() => Err("usage: --schema needs a path".to_string()),
        Some(path) => Ok(Some(read(path)?)),
    }
}

fn proof_command(args: &[String]) -> Result<(), String> {
    let (positional, flags) = split_args(&args[1..])?;
    let usage = "usage: proof issue <image> [--schema PATH] [--output PATH]\n       proof verify <image> <proof> [--schema PATH]";
    let action = positional.first().ok_or_else(|| usage.to_string())?;
    match action.as_str() {
        "issue" => {
            check_flags(&flags, &["--schema", "--output"], usage)?;
            check_positional(&positional, 2, usage)?;
            let schema = schema_arg(&flags)?;
            let image = read(&positional[1])?;
            ensure_distinct(&positional[1], flags.get("--output").map(String::as_str))?;
            if let Some(path) = flags.get("--schema") {
                ensure_distinct(path, flags.get("--output").map(String::as_str))?;
            }
            let proof = Proof::issue_with_schema(&image, schema.as_deref())
                .map_err(|error| format!("{}: {error}", error.code()))?;
            let json = proof.to_json();
            write_output(
                flags.get("--output").map(String::as_str),
                json.as_bytes(),
                None,
            )
        }
        "verify" => {
            check_flags(&flags, &["--schema"], usage)?;
            check_positional(&positional, 3, usage)?;
            let schema = schema_arg(&flags)?;
            let image = read(&positional[1])?;
            let text = read_text(
                &positional[2],
                active_infinity::proof::MAX_SIDECAR_BYTES as u64,
            )?;
            let proof =
                Proof::from_json(&text).map_err(|error| format!("{}: {error}", error.code()))?;
            proof
                .verify_with_schema(&image, schema.as_deref())
                .map_err(|error| format!("{}: {error}", error.code()))?;
            print_line(&format!(
                "ok hash={} size={} nodes={} secrets={}",
                hex(&proof.content_hash),
                proof.size,
                proof.nodes,
                proof.secrets
            ))?;
            Ok(())
        }
        other => Err(format!("usage: unknown proof action {other:?}\n{usage}")),
    }
}

fn dict_command(args: &[String]) -> Result<(), String> {
    let (positional, flags) = split_args(&args[1..])?;
    let usage = "usage: dict train --output <path> [--size N] <sample>...\n       dict apply --dictionary <path> [--decompress] [--level N] [--max-bytes N] [--output PATH] <input>";
    let action = positional.first().ok_or_else(|| usage.to_string())?;
    match action.as_str() {
        "train" => {
            check_flags(&flags, &["--output", "--size"], usage)?;
            if positional.len() < 3 {
                return Err("usage: dict train needs at least two sample files".to_string());
            }
            // Sum the declared sizes first. Reading every sample before any
            // check would let N hostile paths commit N files of memory; the
            // per-file ceiling in `read` does not bound the total. The
            // ceiling here is the library's training-sample cap
            // (INF-COMPRESS-02): reading past it would only hand the library
            // samples it refuses, so the refusal happens before a byte is read.
            let ceiling = MAX_TRAINING_SAMPLE_BYTES as u64;
            let mut declared = 0u64;
            for sample in &positional[1..] {
                let meta =
                    fs::symlink_metadata(sample).map_err(|error| format!("{sample}: {error}"))?;
                if !meta.file_type().is_file() {
                    return Err(format!("{sample}: not a regular file"));
                }
                declared = declared.checked_add(meta.len()).ok_or_else(|| {
                    format!("usage: samples are larger than the {ceiling} byte input ceiling")
                })?;
                if declared > ceiling {
                    return Err(format!(
                        "usage: samples together are larger than the {ceiling} byte input ceiling; train from fewer or smaller samples"
                    ));
                }
            }
            // Read against a shrinking budget: a sample that grew between the
            // metadata pass and the read is refused before it is allocated,
            // and `total` is the bytes actually held.
            let output = flags
                .get("--output")
                .filter(|value| !value.is_empty())
                .ok_or("usage: dict train needs --output <path>")?;
            let mut samples = Vec::with_capacity(positional.len() - 1);
            let mut total = 0usize;
            for sample in &positional[1..] {
                let remaining = ceiling.saturating_sub(total as u64);
                if remaining == 0 {
                    return Err(format!(
                        "usage: samples together are larger than the {ceiling} byte input ceiling; train from fewer or smaller samples"
                    ));
                }
                let bytes = read_capped(Path::new(sample), remaining)?;
                total = total.checked_add(bytes.len()).ok_or_else(|| {
                    format!("usage: samples are larger than the {ceiling} byte input ceiling")
                })?;
                samples.push(bytes);
            }
            let default_size = (total / 8).clamp(256, 110 * 1024);
            let size = flag_number(&flags, "--size", default_size)?;
            if size < 256 {
                return Err("usage: --size must be at least 256 bytes".to_string());
            }
            // INF-COMPRESS-02: the library refuses a dictionary above its
            // cap, so refuse here with the precise reason instead of letting
            // the wrapped library error blame the samples.
            if size > MAX_DICTIONARY_BYTES {
                return Err(format!(
                    "usage: --size {size} is too large; dictionaries are capped at {MAX_DICTIONARY_BYTES} bytes (zstd's --maxdict default)"
                ));
            }
            let bound = size.checked_mul(4).ok_or_else(|| {
                format!("usage: --size {size} is too large for {total} bytes of samples")
            })?;
            if bound > total {
                return Err(format!(
                    "usage: --size {size} is too large for {total} bytes of samples; use at most {}",
                    total / 4
                ));
            }
            let dictionary = train_dictionary(&samples, size).map_err(|error| {
                format!(
                    "{}: add more or larger samples ({} bytes across {})",
                    error.code(),
                    total,
                    samples.len()
                )
            })?;
            for sample in &positional[1..] {
                ensure_distinct(sample, Some(output))?;
            }
            write_output(Some(output), &dictionary, None)?;
            note_stderr(&format!(
                "trained {} bytes from {} samples",
                dictionary.len(),
                samples.len()
            ));
            Ok(())
        }
        "apply" => {
            check_flags(
                &flags,
                &[
                    "--dictionary",
                    "--decompress",
                    "--level",
                    "--max-bytes",
                    "--output",
                ],
                usage,
            )?;
            check_positional(&positional, 2, usage)?;
            // A flag that the selected mode cannot use is a typo, not a hint:
            // accepting it silently would let `--level 99` look applied.
            let decompressing = flags.contains_key("--decompress");
            if decompressing && flags.contains_key("--level") {
                return Err(
                    "usage: --level applies to compression only; drop it with --decompress"
                        .to_string(),
                );
            }
            if !decompressing && flags.contains_key("--max-bytes") {
                return Err("usage: --max-bytes applies to --decompress only".to_string());
            }
            let dictionary_path = flags
                .get("--dictionary")
                .filter(|value| !value.is_empty())
                .ok_or("usage: dict apply needs --dictionary <path>")?;
            ensure_distinct(dictionary_path, flags.get("--output").map(String::as_str))?;
            ensure_distinct(&positional[1], flags.get("--output").map(String::as_str))?;
            let dictionary = read(dictionary_path)?;
            if dictionary.is_empty() {
                return Err("usage: --dictionary must not be empty".to_string());
            }
            let bytes = read(&positional[1])?;
            let output = if decompressing {
                let ceiling = flag_number(&flags, "--max-bytes", 64 * 1024 * 1024)?;
                let codec_ceiling = Limits::default().max_total_bytes;
                if ceiling == 0 || ceiling as u64 > codec_ceiling {
                    return Err(format!(
                        "usage: --max-bytes must be between 1 and the {codec_ceiling} byte codec ceiling"
                    ));
                }
                decompress_with_dictionary(&bytes, ceiling, &dictionary)
            } else {
                let level = flag_signed(&flags, "--level")?.unwrap_or(3);
                let (minimum, maximum) = level_range();
                if !(i64::from(minimum)..=i64::from(maximum)).contains(&level) {
                    return Err(format!(
                        "usage: --level must be between {minimum} and {maximum}"
                    ));
                }
                let level = i32::try_from(level)
                    .map_err(|_| "usage: --level is outside the supported range".to_string())?;
                compress_with_dictionary(&bytes, level, &dictionary)
            }
            .map_err(|error| format!("{}: {error}", error.code()))?;
            write_output(flags.get("--output").map(String::as_str), &output, None)
        }
        other => Err(format!("usage: unknown dict action {other:?}\n{usage}")),
    }
}

fn bench_command(args: &[String]) -> Result<(), String> {
    let usage = "usage: bench <encode|decode|validate|hash> <file> [--iterations N]";
    let (positional, flags) = split_args(&args[1..])?;
    check_flags(&flags, &["--iterations"], usage)?;
    check_positional(&positional, 2, usage)?;
    let operation = positional[0].as_str();
    let path = &positional[1];
    let iterations = flag_number(&flags, "--iterations", 50)?;
    if !(1..=MAX_BENCH_ITERATIONS).contains(&iterations) {
        return Err(format!(
            "usage: --iterations must be between 1 and {MAX_BENCH_ITERATIONS}"
        ));
    }
    let bytes = read(path)?;
    if (bytes.len() as u64).saturating_mul(iterations as u64) > MAX_BENCH_BYTES {
        return Err(format!(
            "usage: iterations x input bytes must not exceed {MAX_BENCH_BYTES}"
        ));
    }
    let decoded = if operation == "encode" {
        Some(
            decode_with(&bytes, DecodeOpts::default())
                .map_err(|error| format!("{}: {error}", error.code()))?,
        )
    } else {
        None
    };

    // Warm the allocator and the caches before timing.
    for _ in 0..3 {
        bench_once(operation, &bytes, decoded.as_ref())?;
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        bench_once(operation, &bytes, decoded.as_ref())?;
        samples.push(start.elapsed().as_nanos() as u64);
    }
    samples.sort_unstable();
    // The line is machine-parsed: keep the input path out of it (a path can
    // contain spaces, `=`, or a newline).
    print_line(&format!(
        "op={operation} bytes={} iterations={iterations} p50_ns={} p95_ns={} p99_ns={}",
        bytes.len(),
        percentile(&samples, 50),
        percentile(&samples, 95),
        percentile(&samples, 99)
    ))?;
    note_stderr(&format!("benched {}", escape_note_arg(path)));
    Ok(())
}

fn bench_once(
    operation: &str,
    bytes: &[u8],
    decoded: Option<&active_infinity::InfinityModule>,
) -> Result<(), String> {
    match operation {
        "encode" => {
            let module = decoded.ok_or("encode bench needs a decoded module")?;
            let image = encode(module).map_err(|error| format!("{}: {error}", error.code()))?;
            std::hint::black_box(image);
        }
        "decode" => {
            let module = decode_with(bytes, DecodeOpts::default())
                .map_err(|error| format!("{}: {error}", error.code()))?;
            std::hint::black_box(module);
        }
        "validate" => {
            validate_with(bytes, DecodeOpts::default())
                .map_err(|error| format!("{}: {error}", error.code()))?;
        }
        "hash" => {
            let hash =
                content_hash_hex(bytes).map_err(|error| format!("{}: {error}", error.code()))?;
            std::hint::black_box(hash);
        }
        other => return Err(format!("usage: unknown bench op {other}")),
    }
    Ok(())
}

fn percentile(sorted: &[u64], percent: usize) -> u64 {
    let last = sorted.len().saturating_sub(1);
    sorted[(last * percent) / 100]
}

fn conformance(args: &[String]) -> Result<(), String> {
    let usage = "usage: conformance run [--manifest path]";
    if args.get(1).map(String::as_str) != Some("run") {
        return Err(format!("{usage}\n{}", usage_line()));
    }
    let (positional, flags) = split_args(&args[1..])?;
    check_flags(&flags, &["--manifest"], usage)?;
    check_positional(&positional, 1, usage)?;
    let manifest_path = flags
        .get("--manifest")
        .cloned()
        .unwrap_or_else(|| "conformance/manifest.json".to_string());
    let manifest = read_text(&manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest)
        .map_err(|error| format!("manifest is not JSON: {error}"))?;
    if manifest["format"].as_str() != Some("active-conformance/1") {
        return Err("usage: the manifest format must be active-conformance/1".to_string());
    }
    // Case paths resolve against the manifest's `base` (relative to the
    // manifest's own directory; the repository manifest uses `..` because its
    // paths are repository-relative).
    let base = manifest["base"].as_str().unwrap_or(".");
    // The base is a second root: an absolute or rooted base would discard the
    // manifest's own directory and read anywhere.
    if Path::new(base).is_absolute()
        || Path::new(base)
            .components()
            .any(|component| matches!(component, Component::Prefix(_) | Component::RootDir))
    {
        return Err("usage: the manifest base must be a relative directory".to_string());
    }
    let base = Path::new(&manifest_path)
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(base);
    // Containment is proved on the canonical path, not on the spelling: a
    // `Component::Prefix` or a rooted path makes `join` replace the base, and a
    // symlinked case file can point anywhere.
    let canonical_base = fs::canonicalize(&base)
        .map_err(|error| format!("manifest base {}: {error}", base.display()))?;
    let cases = manifest["cases"]
        .as_array()
        .ok_or_else(|| "manifest has no cases array".to_string())?;
    if cases.len() > MAX_CONFORMANCE_CASES {
        return Err(format!(
            "usage: a manifest may carry at most {MAX_CONFORMANCE_CASES} cases"
        ));
    }
    if cases.is_empty() {
        // An emptied case list must not pass a release gate having verified
        // nothing.
        return Err("usage: the manifest declares no cases".to_string());
    }
    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut read_bytes = 0u64;
    for case in cases {
        let name = case["name"].as_str().unwrap_or("?");
        let kind = case["kind"].as_str().unwrap_or("");
        let relative = case["path"].as_str().unwrap_or("");
        let relative = Path::new(relative);
        if relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        {
            results.push(json!({
                "name": name,
                "kind": kind,
                "passed": false,
                "detail": "case path escapes the manifest directory",
            }));
            continue;
        }
        let path = base.join(relative);
        let canonical = match fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            Err(_) => {
                results.push(json!({
                    "name": name,
                    "kind": kind,
                    "passed": false,
                    "detail": "case file is missing",
                }));
                continue;
            }
        };
        if !canonical.starts_with(&canonical_base) {
            results.push(json!({
                "name": name,
                "kind": kind,
                "passed": false,
                "detail": "case path escapes the manifest directory",
            }));
            continue;
        }
        let result = match read_capped(&canonical, input_ceiling()) {
            Ok(bytes) => {
                read_bytes = read_bytes.saturating_add(bytes.len() as u64);
                if read_bytes > MAX_CONFORMANCE_BYTES {
                    return Err(format!(
                        "usage: the manifest's cases exceed the {MAX_CONFORMANCE_BYTES} byte read budget"
                    ));
                }
                verify_case_pin(case, &bytes).and_then(|()| check_case(kind, &bytes, case))
            }
            // The reason matters; the runner's absolute path does not belong in
            // a published scorecard.
            Err(error) => Err(error
                .split_once(": ")
                .map(|(_, reason)| reason.to_string())
                .unwrap_or(error)),
        };
        let ok = result.is_ok();
        if ok {
            passed += 1;
        }
        results.push(json!({
            "name": name,
            "kind": kind,
            "passed": ok,
            "detail": result.err(),
        }));
    }
    let total = results.len();
    let scorecard = json!({
        "format": "active-conformance-scorecard/1",
        "manifest": manifest["version"],
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "cases": results,
    });
    print_line(&serde_json::to_string_pretty(&scorecard).unwrap_or_default())?;
    if passed == total {
        Ok(())
    } else {
        Err(format!("{}/{total} conformance cases passed", passed))
    }
}

/// Compare a case's bytes with the manifest's `sha256` and `size` pins.
///
/// Without this an invalid vector is pinned only by its error code, so a
/// truncated, spliced or substituted file that still produces that code passes.
fn verify_case_pin(case: &serde_json::Value, bytes: &[u8]) -> Result<(), String> {
    use sha2::{Digest, Sha256};

    if let Some(size) = case["size"].as_u64() {
        if size != bytes.len() as u64 {
            return Err("case bytes do not match the declared size".to_string());
        }
    }
    if let Some(expected) = case["sha256"].as_str().filter(|text| !text.is_empty()) {
        let digest = Sha256::digest(bytes);
        let mut actual = String::with_capacity(64);
        for byte in digest {
            actual.push_str(&format!("{byte:02x}"));
        }
        if actual != expected.to_ascii_lowercase() {
            return Err("case bytes do not match the declared sha256".to_string());
        }
    }
    Ok(())
}

fn limits_from(case: &serde_json::Value) -> Result<Limits, String> {
    let mut limits = Limits::default();
    let Some(spec) = case["options"]["limits"].as_str() else {
        return Ok(limits);
    };
    for pair in spec.split(',') {
        let (key, value) = pair
            .split_once(':')
            .ok_or_else(|| format!("usage: malformed limit {pair}"))?;
        let value: u64 = value
            .parse()
            .map_err(|_| format!("usage: limit {key} is not a number"))?;
        let narrow =
            || u32::try_from(value).map_err(|_| format!("usage: limit {key} is above u32::MAX"));
        match key {
            "max_nodes" => limits.max_nodes = narrow()?,
            "max_edges" => limits.max_edges = narrow()?,
            "max_children" => limits.max_children = narrow()?,
            "max_fields" => limits.max_fields = narrow()?,
            "max_parts" => limits.max_parts = narrow()?,
            "max_strings" => limits.max_strings = narrow()?,
            "max_string_bytes" => limits.max_string_bytes = narrow()?,
            "max_blobs" => limits.max_blobs = narrow()?,
            "max_blob_bytes" => limits.max_blob_bytes = narrow()?,
            "max_annotations" => limits.max_annotations = narrow()?,
            "max_units" => limits.max_units = narrow()?,
            "max_types" => limits.max_types = narrow()?,
            "max_aux" => limits.max_aux = narrow()?,
            "max_numbers" => limits.max_numbers = narrow()?,
            "max_secrets" => limits.max_secrets = narrow()?,
            "max_secret_bytes" => limits.max_secret_bytes = narrow()?,
            "max_extensions" => limits.max_extensions = narrow()?,
            "max_prov_bytes" => limits.max_prov_bytes = narrow()?,
            "max_prov_entries" => limits.max_prov_entries = narrow()?,
            "max_total_bytes" => limits.max_total_bytes = value,
            "max_depth" => limits.max_depth = narrow()?,
            other => return Err(format!("usage: unknown limit {other}")),
        }
    }
    Ok(limits)
}

fn check_case(kind: &str, bytes: &[u8], case: &serde_json::Value) -> Result<(), String> {
    let limits = limits_from(case)?;
    match kind {
        "valid" => {
            // The manifest's `canonical: "no"` marks a vector that is valid
            // but not canonical: it must be checked leniently, not refused
            // by the default canonical proof (INF-02 made the default prove
            // canonical form, which left this flag consulted only after the
            // refusal — the non-canonical case could never pass).
            let canonical = case["options"]["canonical"].as_str() != Some("no");
            // The validated meta carries the stored hash, already proved
            // against the bytes (`verify_hash` is on by default) — using it
            // instead of `content_hash_hex` matters for the non-canonical
            // case, whose hash helper refuses it under the default proof.
            let meta = validate_with(
                bytes,
                DecodeOpts {
                    limits,
                    verify_canonical: canonical,
                    ..DecodeOpts::default()
                },
            )
            .map_err(|error| format!("{}: {error}", error.code()))?;
            let actual = active_infinity::ir::hash_hex(&meta.content_hash);
            let expected = case["content_hash"].as_str().unwrap_or("");
            if actual != expected {
                return Err(format!("hash {actual} != {expected}"));
            }
            let decoded = decode_with(
                bytes,
                DecodeOpts {
                    limits,
                    verify_canonical: canonical,
                    ..DecodeOpts::default()
                },
            )
            .map_err(|error| format!("{}: {error}", error.code()))?;
            if canonical
                && encode(&decoded).map_err(|error| format!("{}: {error}", error.code()))? != bytes
            {
                return Err("re-encode differs".to_string());
            }
            if !canonical {
                // NF-INF02-01: the non-canonical case must also prove the
                // repair: re-encoding the leniently decoded module yields
                // canonical bytes that differ from the input and pass the
                // strict proof.
                let repaired =
                    encode(&decoded).map_err(|error| format!("{}: {error}", error.code()))?;
                if repaired == bytes {
                    return Err("non-canonical case re-encoded unchanged".to_string());
                }
                validate_with(&repaired, DecodeOpts::default())
                    .map_err(|error| format!("repair did not validate: {}", error.code()))?;
            }
            Ok(())
        }
        "invalid" => {
            let error = validate_canonical(bytes, limits)
                .err()
                .ok_or_else(|| "accepted invalid".to_string())?;
            let expected = case["expected_code"].as_str().unwrap_or("");
            if error.code() != expected {
                return Err(format!("{} != {expected}", error.code()));
            }
            Ok(())
        }
        "invalid_stream" => {
            let mut decoder = StreamDecoder::new();
            let error = match feed(&mut decoder, bytes) {
                Ok(()) => decoder
                    .finish()
                    .err()
                    .ok_or_else(|| "accepted invalid stream".to_string())?,
                Err(error) => error,
            };
            let expected = case["expected_code"].as_str().unwrap_or("");
            if error.code() != expected {
                return Err(format!("{} != {expected}", error.code()));
            }
            Ok(())
        }
        other => Err(format!("unknown case kind {other:?}")),
    }
}

/// Largest file the CLI reads: the codec's image ceiling plus envelope slack.
///
/// A larger file cannot be a valid input for this tool, and reading it first
/// would let a hostile path force an allocation before any check runs.
fn input_ceiling() -> u64 {
    Limits::default().max_total_bytes.saturating_add(4096)
}

/// Largest stream container: the image ceiling plus frame overhead.
///
/// A frame is a 32-byte header plus at most `MAX_FRAME_PAYLOAD` bytes, so even
/// the smallest chunk size adds 32 bytes per 4 KiB of image. 64 MiB covers a
/// 1 GiB image at 512-byte chunks.
fn stream_ceiling() -> u64 {
    input_ceiling().saturating_add(64 << 20)
}

fn read(path: impl AsRef<Path>) -> Result<Vec<u8>, String> {
    read_capped(path.as_ref(), input_ceiling())
}

fn read_text(path: &str, limit: u64) -> Result<String, String> {
    let bytes = read_capped(Path::new(path), limit)?;
    String::from_utf8(bytes).map_err(|_| format!("{path}: not UTF-8"))
}

fn read_capped(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    // Refuse a non-regular path before opening it: `open` on a FIFO blocks
    // until a writer appears, which turns a bad argument into a hang.
    let declared = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !declared.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let file = fs::File::open(path).map_err(|error| error.to_string())?;
    let meta = file.metadata().map_err(|error| error.to_string())?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    if meta.len() > limit {
        return Err(format!(
            "{}: file is larger than the {limit} byte input ceiling",
            path.display()
        ));
    }
    // A sparse file can be large without holding data; do not reserve the whole
    // declared size up front. The read itself is bounded below.
    let reserve = usize::try_from(meta.len())
        .unwrap_or(usize::MAX)
        .min(1 << 20);
    let mut bytes = Vec::with_capacity(reserve);
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "{}: file grew past the {limit} byte input ceiling",
            path.display()
        ));
    }
    Ok(bytes)
}

/// The `store get` write path (R2-INF-CLI-03 rework 2, F2): route the
/// write through this helper so the forbidden root is passed into
/// `write_output`. The re-check is the authoritative containment gate:
/// the pre-write check resolves the not-yet-created root lexically and a
/// mistyped spelling can pass it, while the re-check re-resolves the root
/// after `Store::open`, when the root exists.
///
/// CAND-R2-INF-CLI03-R3-F1: the rework-2 comment used to claim the root
/// was "structurally forced" into `write_output` by this helper. That is
/// not true in Rust, and the probe disproves it: a call site can call
/// `write_output` directly with `None`, or this helper can stop passing
/// the root, and no test fails (checks-log runs 03/05/06). The helper is
/// the convention, not the enforcement; the enforcement is the seam
/// in `write_output` (see `expected_store_root`) plus the run()-level
/// e2e test that arms it. The seam is consulted in every build, debug
/// and release alike (CAND-R2-INF-CLI03-R3-F1-R1-L3: it used to be
/// debug-only, so a release binary ignored the variable entirely and
/// the pin was vacuous there).
fn store_get_output(root: &str, output: Option<&str>, bytes: &[u8]) -> Result<(), String> {
    store_get_output_checked(root, output, bytes, expected_store_root().as_deref())
}

/// The `store get` write path with the seam value supplied by the caller
/// (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F1): the production call passes the
/// value `store_get_output` read from the environment, so the seam still
/// pins the wiring there; the lib unit tests pass `None`, so an exported
/// `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` in a developer or CI shell
/// cannot refuse them before the containment re-check. The re-check
/// itself always runs -- `None` only skips the seam, never the
/// containment gate -- so the unit tests still pin the refusal they were
/// written for.
fn store_get_output_checked(
    root: &str,
    output: Option<&str>,
    bytes: &[u8],
    expected: Option<&str>,
) -> Result<(), String> {
    write_output_checked(output, bytes, Some(root), expected)
}

/// The expected store root carried by the test seam for the
/// `store get` root pin (CAND-R2-INF-CLI03-R3-F1-R1-L2).
///
/// When `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` is set to a non-empty
/// value, it names the store root `write_output` must see: `write_output`
/// refuses a call whose forbidden root is missing or resolves to a
/// different directory (see `forbidden_root_matches_expected`). The
/// previous seam pinned only `Some(_)` -- a call site passing `Some(".")`,
/// `Some("")`, `Some("/nonexistent")`, or a stale root passed the guard
/// while containment compared against the wrong root (registry row 1084;
/// probe: checks-log legs P1/P2). Carrying the expected root in the seam
/// closes that: the armed test must set the variable to the store it
/// actually uses, and a wrong root refuses.
/// The seam is consulted in every build (CAND-R2-INF-CLI03-R3-F1-R1-L3:
/// it used to be consulted only in debug builds, `cfg!(debug_assertions)`
/// at the call site in `write_output`, so a release binary ignored the
/// variable entirely and the pin was vacuous there). It can only deny,
/// never allow: when the variable is unset or empty the binary behaves
/// exactly as before, and when it is armed a `store get` whose root is
/// missing or mismatched is refused -- no write the re-check would
/// refuse is ever allowed. Its
/// only purpose is to let the run()-level e2e tests prove that `store
/// get`'s write path carries the root through the production path -- the
/// helper unit test alone cannot, because a refactor can drop the root at
/// the call site (or bypass `store_get_output`); the armed success test
/// (`store_get_carries_the_store_root_into_write_output_when_the_seam_is_armed`)
/// is the pin that catches that (row 1266 probe P2 proves the armed test
/// fails on a dropped root today; the 970 runs 03/05/06 predate the L2
/// seam change, so their pass does not describe the current pin). Other
/// commands pass `None` legitimately (no store is in play there); the seam
/// is armed only for the `store get` invocations in the pin tests, as an
/// environment variable on those child processes -- never process-wide, so
/// it cannot leak into any other test. The pin tests include a
/// release-profile case
/// (`store_get_seam_refuses_a_mismatched_root_in_release_builds` in
/// tests/cli_tests.rs) that runs in both profiles since row 1265 (its
/// `#[cfg(not(debug_assertions))]` was deleted), and
/// the CI CLI jobs run the suite under `--release` too, so the pin is
/// gated in both profiles.
fn expected_store_root() -> Option<String> {
    std::env::var("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT")
        .ok()
        .filter(|value| !value.is_empty())
}

/// Whether `forbidden_root` is the root the seam expects
/// (CAND-R2-INF-CLI03-R3-F1-R1-L2). Both sides go through
/// `resolve_output_path`, so spellings of the same directory (a trailing
/// separator, a `.`/`..` step, a case-variant spelling on Windows) still
/// match, while an unrelated root, a stale root, `"."` (the crate root
/// under `cargo test`), `""` (also the working directory), and
/// `/nonexistent` do not. A resolution failure on either side fails
/// closed: the roots cannot be shown equal, so the call refuses. A
/// separate pure function (no environment read) so the comparison is
/// unit-testable without setting a process-wide variable: lib tests run
/// in parallel in one process, and a test that set the seam variable
/// would change what every concurrent `write_output` call sees.
fn forbidden_root_matches_expected(forbidden_root: Option<&str>, expected: &str) -> bool {
    let Some(root) = forbidden_root else {
        return false;
    };
    match (resolve_output_path(root), resolve_output_path(expected)) {
        (Ok(actual), Ok(want)) => actual == want,
        _ => false,
    }
}

/// Write `bytes` to `--output`, or to stdout when no output is given.
///
/// The write goes through a temp file plus an atomic rename, so a crash
/// leaves the old file intact. `forbidden_root` is `Some` only for
/// `store get` (R2-INF-CLI-03 rework 1): the pre-write containment check
/// (`ensure_output_outside_store`) runs before the store is read, and a
/// large `get` leaves a wide window for the destination directory to be
/// swapped for a symlink or junction into the store root after that check.
/// The rename would then replace a stored object or signature envelope
/// with the retrieved image. So once the temp file is created, its real
/// parent directory is canonicalized and compared against the canonical
/// root; if it resolves inside the root the temp is removed and the write
/// is refused. The re-check catches only a swap that happened before
/// the temp file was created: it canonicalizes the temp's parent once,
/// after creation and before the write, so a swap after creation is
/// invisible to it. A swap after creation is a different matter -- it
/// needs write access to the destination's parent directory, and the
/// root check says nothing about that directory. The post-creation swap
/// on Linux is narrowed, not closed, by two layers: the root's mode-bit refusal --
/// `Store::open` refuses a group- or world-writable root, so another
/// user cannot plant the temp name inside the root in the first place
/// -- and the pre-rename identity check (temp_file_still_ours, below),
/// which refuses a planted temp name regardless of the root's mode.
/// The remaining Unix residual is only the check-then-rename race: a
/// swap landing between the check and the rename. That refusal is a
/// mode-bit test only (`mode & 0o022`) (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2:
/// this paragraph used to credit the re-check with the Linux closure;
/// the re-check runs once, after creation, so a post-creation swap is
/// invisible to it).
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F2-R1: this paragraph used to
/// credit the root's mode-bit refusal alone with closing the swap; a
/// planted temp name is refused by the identity check regardless of
/// root mode, so the Unix residual is the check-then-rename race, not
/// the whole write window.)
/// POSIX.1e stores the ACL
/// mask in the mode group bits, so a POSIX ACL grant that needs a mask
/// write shows up there and is refused with it: a `0755` root with a
/// POSIX ACL granting another user `rwx` is refused on Linux, not passed
/// (CAND-R2-INF-CLI03-R3-F3 -- the rework-2 comment had this backwards:
/// the grant forces the mask to `rwx`, `stat` shows `0775`). What the
/// mode-bit test cannot see is the same residual as on Windows:
/// non-POSIX ACLs -- macOS (the directory grant
/// `chmod +a "everyone allow list,search,add_file,add_subdirectory,delete_child"` leaves
/// `0755`), NFSv4/SMB mounts -- and a writable parent directory of the
/// destination. On macOS `Store::open` accepts such a root: on Unix the
/// mode-bit test refuses a mode-writable root, but on macOS it is blind
/// to ACLs, so an ACL-broadened `0755` root is accepted, and the
/// post-creation swap stays open there. A plain `write` ACE is not such
/// a broadening: `write` is a non-directory permission on macOS, so
/// that ACE is inert on a directory. On Windows the refusal does not
/// exist at all (R2-INF-CLI-03 rework 2, F1): `Store::open` accepts any
/// root, and the directory inherits the parent ACL, so a shared Windows
/// root leaves the post-creation swap open as a documented residual (see
/// `docs/spec/store.md`); the damage is bounded, because a substituted
/// object fails the content-hash check and `get` reports it as absent or
/// unreadable. All other call sites pass `None`: no store is in play there.
///
/// CAND-R2-INF-CLI03-R3-F3-R1-A2: the temp name is visible in the
/// directory once created (`.{name}.tmp.{pid}.{slot}` with the slot
/// seeded from a mixed 64-bit seed since A3, plus a static counter), so
/// a co-tenant with write to the destination directory can rename the
/// temp away between creation and rename and plant a file or symlink at
/// the same name; the rename would then publish attacker-chosen bytes
/// -- or a link to them -- at `--output` and exit 0. On Unix the temp's identity (`dev`, `ino`, read from the
/// open file) is recorded at creation and re-checked against
/// `symlink_metadata` of the path immediately before the rename; a
/// planted file, a planted symlink, or a missing temp refuses instead
/// of publishing. That shrinks the window to the check-then-rename
/// instant; it cannot close it entirely, because the check and the
/// rename are two syscalls and a swap can still land between them, but
/// the attacker then has to win a microsecond race instead of the
/// whole write. On Windows there is no stable file identity on stable
/// Rust (the same reason the store pins its root with a token file
/// instead), so the check does not run there and the substitution stays
/// a documented residual.
///
/// CAND-R2-INF-CLI03-R3-F3-R1-A3: the slot seed used to be
/// `subsec_nanos` alone, so a co-writer who could observe the pid and
/// bracket the call to a narrow window around a chosen instant could
/// pre-create the 64 names the write would try and force `cannot
/// create a temporary output file`. The seed now mixes the full clock,
/// the pid, and a per-process sequence (`temp_name_seed`, the
/// `Store::scratch_seed` construction), so the name set for a call time
/// is no longer enumerable. The write still fails closed if all 64
/// names are occupied -- the failure mode is unchanged, only the
/// attacker's ability to force it is gone.
///
/// CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F1: this function reads the
/// store-root test seam (`expected_store_root`) once and delegates to
/// `write_output_checked`. The lib unit tests call that function
/// directly with `expected: None`, so an exported
/// `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` in a developer or CI shell
/// cannot refuse them before the containment re-check -- the crate
/// suite is hermetic to the ambient seam. The seam wiring itself is
/// pinned by the run()-level e2e tests in tests/cli_tests.rs, not by
/// the unit tests.
fn write_output(
    output: Option<&str>,
    bytes: &[u8],
    forbidden_root: Option<&str>,
) -> Result<(), String> {
    write_output_checked(
        output,
        bytes,
        forbidden_root,
        expected_store_root().as_deref(),
    )
}

/// The write with the seam value supplied by the caller
/// (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F1): `Some(expected)` is the
/// production path -- the value `write_output` read from the
/// environment; `None` is the lib-unit-test path, which never consults
/// the seam. `None` only skips the seam check below; the containment
/// re-check further down always runs, so the unit tests still pin the
/// refusal they were written for.
fn write_output_checked(
    output: Option<&str>,
    bytes: &[u8],
    forbidden_root: Option<&str>,
    expected: Option<&str>,
) -> Result<(), String> {
    // CAND-R2-INF-CLI03-R3-F1-R1-L2/L3 (test seam): fail closed when the
    // caller carries no forbidden root, or a root that does not resolve
    // to the expected store root, while the seam is armed. The re-check
    // below can only run when it knows the root; a `store get` that
    // silently passes `None` -- or a wrong root -- re-opens the
    // post-precheck destination swap the re-check exists to close, and
    // no test caught it until this seam. Placed before the stdout branch
    // on purpose: the pin is about the wiring (the root reaching
    // `write_output`), not the destination. The check is unconditional
    // since L3: it used to sit behind `cfg!(debug_assertions)`, so a
    // release binary ignored the variable entirely and the pin was
    // vacuous there. It can only deny, never allow -- unarmed it
    // changes nothing.
    if let Some(expected) = expected {
        if forbidden_root.is_none() {
            return Err(concat!(
                "internal error: write_output reached without the store root ",
                "(ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT is set); the containment ",
                "re-check cannot run without the root",
            )
            .to_string());
        }
        if !forbidden_root_matches_expected(forbidden_root, expected) {
            return Err(format!(
                "internal error: write_output reached with a forbidden root ({}) that does not match the expected store root ({}) (ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT is set); the containment re-check cannot run against the wrong root",
                forbidden_root.unwrap_or(""),
                expected
            ));
        }
    }
    let Some(path) = output else {
        // R2-INF-CLI-04: a closed stdout is a quiet success, the same as
        // `print_line` -- a consumer that closed the pipe (`encode x | head`)
        // must exit 0, not 1 with "Broken pipe". Any other write error is
        // still reported. Both writers share `write_stdout` (rework 2, F1),
        // so the policy cannot drift between them.
        return write_stdout(bytes);
    };
    let path = Path::new(path);
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("usage: --output needs a file name")?;
    static SLOT: AtomicU64 = AtomicU64::new(0);
    // CAND-R2-INF-CLI03-R3-F3-R1-A3: the slot seed mixes the full clock,
    // the process id, and a per-process sequence -- the same construction
    // as `Store::scratch_seed`. The old seed was `subsec_nanos` alone, so
    // a co-writer who could observe the pid and bracket the call to a
    // narrow window around a chosen instant could pre-create the 64
    // names the write would try and force `cannot create a temporary
    // output file`. A 30-bit seed drawn from a clock the attacker can
    // read is guessable; the mixed 64-bit seed is not enumerable for any
    // call time, and the per-process sequence is private to this process.
    let seed = temp_name_seed();
    let mut temp = PathBuf::new();
    let mut file = None;
    for _ in 0..64 {
        let slot = seed.wrapping_add(SLOT.fetch_add(1, Ordering::Relaxed));
        temp = directory.join(format!(".{name}.tmp.{}.{slot}", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&temp) {
            Ok(opened) => {
                file = Some(opened);
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.to_string()),
        }
    }
    let Some(mut file) = file else {
        return Err("cannot create a temporary output file".to_string());
    };
    // CAND-R2-INF-CLI03-R3-F3-R1-A2 (Unix): record the temp file's
    // identity from the open handle now, before anything else can
    // happen to the path: the name is visible in the directory once
    // created, and a co-tenant with
    // write to the destination directory can rename the temp away and
    // plant a file or symlink at the same name before the rename below.
    // The identity is re-checked immediately before the rename. A temp
    // whose identity cannot be established is not published: refusing
    // costs a failed write, publishing costs attacker-chosen bytes at
    // `--output`. On Windows there is no stable file identity on stable
    // Rust (see `temp_file_identity`), so this is Unix-only and the
    // substitution stays a documented residual there.
    #[cfg(unix)]
    let temp_identity = match temp_file_identity(&file) {
        Some(identity) => identity,
        None => {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err("cannot identify the temporary output file".to_string());
        }
    };
    // R2-INF-CLI-03 rework 1 (F1): re-check containment now that the temp
    // file exists, against the directory the filesystem actually resolved
    // -- the pre-write check ran before the (potentially long) store read,
    // and the destination directory may have been swapped for a symlink or
    // junction into the forbidden root since. The temp is still empty here,
    // so refusing costs nothing; drop the handle first (Windows cannot
    // remove an open file), then remove the temp. Any resolution failure
    // fails closed: the write is refused rather than risking the store.
    if let Some(root) = forbidden_root {
        let inside = (|| {
            let Ok(canonical_root) = resolve_output_path(root) else {
                return true;
            };
            let Some(parent) = temp.parent() else {
                return true;
            };
            let Ok(canonical_parent) = fs::canonicalize(parent) else {
                return true;
            };
            canonical_parent.starts_with(&canonical_root)
        })();
        if inside {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(
                "usage: --output must not be inside the store root (--root); it would overwrite a stored object or signature"
                    .to_string(),
            );
        }
    }
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(error.to_string());
    }
    // CAND-R2-INF-CLI03-R3-F3-R1-A2 (Unix): the temp is still the file
    // this process created, or the write is refused. The rename below
    // publishes whatever the temp path names at that instant -- a file
    // or symlink planted at the temp name after creation
    // would land at `--output` and the CLI would exit 0. The check runs
    // immediately before the rename so the window is the
    // check-then-rename instant, not the whole write; a swap landing
    // inside that instant is still possible (two syscalls), and is a
    // residual. A refusal removes the temp path -- for a planted
    // symlink that removes the link, not its target.
    #[cfg(unix)]
    if !temp_file_still_ours(&temp, temp_identity) {
        let _ = fs::remove_file(&temp);
        return Err(
            "refusing to publish --output: the temporary output file was replaced before the rename"
                .to_string(),
        );
    }
    // `rename` replaces the destination entry (it does not write through a
    // symbolic link), so a crash leaves the old file intact.
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error.to_string());
    }
    Ok(())
}

/// Seed for the temp-name slots (CAND-R2-INF-CLI03-R3-F3-R1-A3): the same
/// construction as `Store::scratch_seed` -- the full clock in nanoseconds,
/// the process id rotated into the high half, and a per-process sequence
/// multiplied by the golden-ratio constant. The clock alone is not enough:
/// its sub-second part is the only part that varies quickly, and an
/// attacker who can read the clock and bracket the call time can
/// enumerate it; the pid separates processes, the sequence separates
/// calls inside one process (and is private to it), and the full
/// nanosecond count separates runs. The names are still not a secret --
/// they are visible in the directory once created, and the A2 identity
/// check still guards the post-creation swap -- but they can no longer
/// be enumerated in advance, so occupying the name set for a call time
/// is no longer feasible: the attacker would have to guess the exact
/// call nanosecond AND the process-private sequence.
fn temp_name_seed() -> u64 {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    nanos
        ^ u64::from(std::process::id()).rotate_left(32)
        ^ sequence.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// A stable identity for a file, when the platform exposes one
/// (CAND-R2-INF-CLI03-R3-F3-R1-A2): the open handle's `(dev, ino)` on
/// Unix. The identity is read from the handle, never the path, so it is
/// the file this process created even if the path has already been
/// swapped underneath it. On Windows there is no file-index identity on
/// stable Rust: `MetadataExt::file_index` and `volume_serial_number`
/// are nightly-only (`windows_by_handle`, rust-lang/rust#63010), and
/// this crate forbids `unsafe` code, so the Win32
/// `GetFileInformationByHandle` route is closed too -- the same reason
/// the store pins its root with a token file instead. The pre-rename
/// check therefore does not run on Windows, and the temp-name
/// substitution stays a documented residual there.
#[cfg(unix)]
fn temp_file_identity(file: &fs::File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|meta| (meta.dev(), meta.ino()))
}

/// Whether the path still names the temp file this process created
/// (CAND-R2-INF-CLI03-R3-F3-R1-A2): on Unix the `(dev, ino)` recorded
/// at creation must match `symlink_metadata` of the path now, and the
/// path must not be a symlink. `symlink_metadata` (not `metadata`) so a
/// planted symlink is seen as a link, not followed to its target.
/// Anything else refuses: a planted file has a different inode, a
/// planted symlink fails the link check, a renamed-away temp fails the
/// lookup. A hard link to the same file passes by construction -- it IS
/// the same file, same bytes -- so it is not a substitution. The check
/// is the seam the unit tests pin; `write_output` calls it immediately
/// before the rename.
#[cfg(unix)]
fn temp_file_still_ours(temp: &Path, identity: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = fs::symlink_metadata(temp) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.dev() == identity.0 && meta.ino() == identity.1
}

/// Refuse an output path that names an input: a truncating write would destroy
/// the source before the command finished reading it.
fn ensure_distinct(input: &str, output: Option<&str>) -> Result<(), String> {
    let Some(output) = output else {
        return Ok(());
    };
    let same = match (fs::canonicalize(input), fs::canonicalize(output)) {
        (Ok(a), Ok(b)) => a == b,
        _ => input == output,
    };
    if same {
        return Err("usage: --output must differ from the input file".to_string());
    }
    Ok(())
}

/// Refuse an output path that resolves inside a store root: `write_output`
/// writes through a temp file plus an atomic rename, and that rename would
/// replace a stored object or signature envelope with the retrieved image,
/// so a read command would silently destroy store evidence (R2-INF-CLI-03).
/// The check runs before `Store::open` and before any read or write, so a
/// refusal leaves no partial state behind -- not even `write_output`'s temp
/// file, and not even a store directory. A path that cannot be resolved
/// fails closed: the read is refused rather than risking the store.
/// This is an early, best-effort refusal that creates no state: it
/// resolves the not-yet-created root lexically, so a mistyped spelling
/// can pass it, and the re-check in `write_output` is the gate
/// (R2-INF-CLI-03 rework 2, F2).
fn ensure_output_outside_store(root: &str, output: Option<&str>) -> Result<(), String> {
    let Some(output) = output else {
        return Ok(());
    };
    let canonical_root = resolve_output_path(root).map_err(|error| error.to_string())?;
    let resolved = resolve_output_path(output).map_err(|error| error.to_string())?;
    if resolved.starts_with(&canonical_root) {
        return Err(
            "usage: --output must not be inside the store root (--root); it would overwrite a stored object or signature"
                .to_string(),
        );
    }
    Ok(())
}

/// Resolve a path the way the filesystem will see it: absolutize against
/// the working directory, canonicalize the longest existing ancestor (the
/// file itself usually does not exist yet), then re-apply the remaining
/// components lexically, so `..` cannot smuggle the path back under the
/// store root and a symlink cannot hide where the write will land.
fn resolve_output_path(path: &str) -> io::Result<PathBuf> {
    let absolute = if Path::new(path).is_absolute() {
        PathBuf::from(path)
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut existing = absolute.as_path();
    let mut rest: Vec<Component<'_>> = Vec::new();
    while fs::canonicalize(existing).is_err() {
        match existing.parent() {
            Some(parent) => {
                rest.push(
                    existing
                        .components()
                        .next_back()
                        .expect("a path with a parent has a last component"),
                );
                existing = parent;
            }
            None => return fs::canonicalize(existing),
        }
    }
    let mut resolved = fs::canonicalize(existing)?;
    for component in rest.iter().rev() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir => {}
            _ => resolved.push(component.as_os_str()),
        }
    }
    Ok(resolved)
}

fn signing_seed(flags: &BTreeMap<String, String>) -> Result<Option<[u8; 32]>, String> {
    if let Some(path) = flags.get("--sign-file") {
        if path.is_empty() {
            return Err("usage: --sign-file needs a path".to_string());
        }
        // A seed file readable by other users is a leaked seed. Refuse it
        // rather than sign and warn (audit AI-02).
        if flags.contains_key("--allow-insecure-seed") {
            // The caller accepts the exposure explicitly (the same shape
            // as --i-accept-argv-key-leak): say so on stderr, or the
            // signed object hides that its seed was exposed.
            note_stderr("warning: --allow-insecure-seed was passed; the seed file may be readable by other users");
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(path)
                    .map_err(|error| format!("usage: --sign-file: {error}"))?
                    .permissions()
                    .mode();
                if mode & 0o077 != 0 {
                    return Err(
                        "usage: --sign-file must not be readable by group or other (chmod 600)"
                            .to_string(),
                    );
                }
            }
            #[cfg(not(unix))]
            {
                // No permission check exists on this platform: Rust's std
                // exposes no ACL API, and this codebase forbids unsafe
                // code (AGENTS.md), so a Windows DACL check cannot be
                // written here. Refuse rather than sign from a file whose
                // permissions cannot be verified (INF-CLI-02 / XPL-INF-04);
                // the flag above is the explicit escape hatch.
                return Err(
                    "usage: --sign-file cannot verify the seed file is private on this platform; pass --allow-insecure-seed when you accept that the seed may be readable by other users"
                        .to_string(),
                );
            }
        }
        let text = read_text(path, MAX_SEED_BYTES)?;
        return parse_seed(text.trim()).map(Some);
    }
    if let Some(seed) = flags.get("--sign") {
        if seed.is_empty() {
            return Err("usage: --sign needs a hex seed".to_string());
        }
        // A seed on argv is visible in process listings and shell history. It
        // stays reachable only behind a flag that cannot be typed by accident
        // (audit AI-02).
        if !flags.contains_key("--i-accept-argv-key-leak") {
            return Err(
                "usage: --sign puts the seed in the process list; use --sign-file PATH, \
                 or pass --i-accept-argv-key-leak when you accept that exposure"
                    .to_string(),
            );
        }
        note_stderr(
            "warning: the signing seed was passed on argv and may be visible to other users",
        );
        return parse_seed(seed).map(Some);
    }
    match std::env::var("ACTIVE_INFINITY_SIGN_SEED") {
        Ok(seed) if seed.is_empty() => Err(
            "usage: ACTIVE_INFINITY_SIGN_SEED is set but empty; unset it or provide a seed"
                .to_string(),
        ),
        Ok(seed) => {
            // Signing from the environment is still signing: say so, or an
            // operator cannot tell a signed object from an unsigned one.
            // But the note claims a completed signature, so it is emitted
            // only after the seed parses (CAND-R2-INF-CLI02-R1-F5-R1-L2):
            // with an invalid seed the command exits 2, and stderr must
            // not say it signed.
            let seed = parse_seed(&seed).map(Some)?;
            note_stderr("note: signed with the seed from ACTIVE_INFINITY_SIGN_SEED");
            Ok(seed)
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        // A set-but-non-Unicode value is not "unset": silently storing
        // an unsigned object would contradict the empty-value refusal
        // above and COPILOT-MARATHON.md:943
        // (CAND-R2-INF-CLI02-R1-F5-R1-F1).
        Err(std::env::VarError::NotUnicode(_)) => Err(
            "usage: ACTIVE_INFINITY_SIGN_SEED is set but is not valid Unicode; unset it or provide a 64-hex seed"
                .to_string(),
        ),
    }
}

fn parse_seed(text: &str) -> Result<[u8; 32], String> {
    parse_hash(text).map_err(|_| "usage: signing seed must be 64 hex characters".to_string())
}

fn parse_public_key(text: &str) -> Result<[u8; 32], String> {
    parse_hash(text).map_err(|_| "usage: public key must be 64 hex characters".to_string())
}

fn parse_hash(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err("usage: hash must be 64 hex characters".to_string());
    }
    // `from_str_radix` accepts a leading `+`; a hash is hex only.
    if !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("usage: hash must be 64 hex characters".to_string());
    }
    let mut hash = [0u8; 32];
    for (index, chunk) in text.as_bytes().chunks(2).enumerate() {
        let value = std::str::from_utf8(chunk)
            .map_err(|_| "usage: hash must be hexadecimal".to_string())?;
        hash[index] = u8::from_str_radix(value, 16)
            .map_err(|_| "usage: hash must be hexadecimal".to_string())?;
    }
    Ok(hash)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn usage_line() -> &'static str {
    "usage: active-infinity-cli <encode|decode|validate|hash|stream|store|dict|proof|bench|conformance|doctor|version|help> ..."
}

fn usage() -> String {
    format!(
        "{}\n       run `active-infinity-cli help` for examples",
        usage_line()
    )
}

fn help_text() -> String {
    format!(
        "active-infinity-cli {} (active-infinity {VERSION})

usage: active-infinity-cli <command> [options]

  encode <source.active> [--name NAME] [--output PATH]
      Compile Active text to canonical AINF bytes.
  decode <image.ainf>
      Validate, then print the redacted JSON projection (never secrets).
  validate <image.ainf>
      Fail-closed validation; prints node and byte counts.
  validate-canonical <image.ainf>
      Prove the image is the canonical encoding of its own content;
      `validate` already proves this, this states it explicitly.
  hash <image.ainf>
      Print the Blake3 content hash over canonical bytes.
  stream <stream.ains>
      Reassemble an AINS stream and print its hash.
  store put <image.ainf> [--root DIR] [--sign SEED_HEX --i-accept-argv-key-leak | --sign-file PATH [--allow-insecure-seed]]
  store get <hash> [--root DIR] [--output PATH] [--verify] [--key PUBLIC_HEX]
  store signature <hash> [--root DIR]
      Content-addressed local store (default root .active-store). --sign keeps a
      detached Ed25519 envelope next to the object; prefer --sign-file or
      ACTIVE_INFINITY_SIGN_SEED because a seed on argv is visible to other
      processes. --sign-file refuses a seed file other users can read;
      where the platform cannot check that, --allow-insecure-seed accepts
      the exposure explicitly. --verify requires an envelope and --key pins
      the signer. Without --key, --verify proves only that the envelope is
      self-consistent with its own key, not who signed it. An unpinned
      verification still delivers the image and prints the note, but exits
      3, so a gate checking only the exit code cannot mistake it for a
      pinned-key check.
      `signature` prints the stored key and hash.
  dict train --output <dict> [--size N] <sample>...
  dict apply --dictionary <dict> [--decompress] [--level N] [--max-bytes N] [--output PATH] <input>
      Train or apply a zstd dictionary. Dictionaries are capped at {MAX_DICTIONARY_BYTES} bytes and training samples at {MAX_TRAINING_SAMPLE_BYTES} bytes total. Hashes stay over uncompressed bytes.
  proof issue <image> [--schema PATH] [--output PATH]
      Write a JSON sidecar: content hash, size, counts, secrets, dialect and an
      optional companion-schema hash.
  proof verify <image> <proof> [--schema PATH]
      Recompute the properties and refuse any mismatch (infinity/proof).
  bench <encode|decode|validate|hash> <file> [--iterations N]
      Local microbench: prints p50/p95/p99 in nanoseconds.
  conformance run [--manifest PATH]
      Run the vector pack; prints a JSON scorecard.
  doctor
      Version, features and exit-code summary.
  help
      This text.

Every command rejects unknown flags and extra arguments. Exit codes: 0 success,
1 failure, 2 usage, 3 unpinned verification.

Examples:
  active-infinity-cli encode app.active --name app.active --output app.ainf
  active-infinity-cli hash app.ainf
  active-infinity-cli decode app.ainf
  active-infinity-cli store get <hash> --verify --key <public-key-hex>
  active-infinity-cli conformance run --manifest conformance/manifest.json
  active-infinity-cli dict train --output frames.dict tests/vectors/valid/*.ainf
  active-infinity-cli bench validate app.ainf --iterations 100

Compression is transport and storage only; the content hash is always computed
over the uncompressed canonical image.",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory under `%TEMP%` that deletes itself when the test
    /// ends, so a unit test never leaves `write-output-*` dirs behind.
    struct TempDir {
        path: PathBuf,
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn temp_dir(name: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "active-infinity-cli-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("temp dir");
        TempDir { path }
    }

    /// Create a directory link pointing at `target`: a symlink on Unix, a
    /// junction on Windows (junctions need no privilege; `mklink /J` is a
    /// Windows built-in, like the `fsutil` the e2e suite already shells out
    /// to).
    fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).expect("symlink dir");
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    link.to_str().expect("link path"),
                    target.to_str().expect("target path"),
                ])
                .status()
                .expect("spawn mklink");
            assert!(status.success(), "mklink /J failed");
        }
    }

    /// R2-INF-CLI-03 rework 1 (F1): `write_output` re-checks containment
    /// after the temp file is created. A destination directory that is a
    /// symlink or junction into the forbidden root -- the deterministic
    /// stand-in for the directory being swapped after the pre-write check
    /// -- is refused, the temp file is removed, and nothing lands in the
    /// root. The control next door proves the check does not over-refuse:
    /// the same call with a genuinely outside destination writes the file.
    /// The call goes through `write_output_checked` with `expected: None`
    /// (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F1), so the ambient seam cannot
    /// refuse it -- the re-check is what this test pins, not the seam.
    #[test]
    fn write_output_refuses_a_temp_whose_real_parent_is_the_forbidden_root() {
        let dir = temp_dir("write-output-forbidden-root");
        let root = dir.path.join("store");
        fs::create_dir_all(&root).expect("forbidden root");
        let outside = dir.path.join("export");
        fs::create_dir_all(&outside).expect("export dir");
        link_dir(&root, &outside.join("link"));

        let through_link = outside.join("link").join("out.ainf");
        let refused = write_output_checked(
            Some(through_link.to_str().expect("output path")),
            b"retrieved image",
            Some(root.to_str().expect("root path")),
            None,
        );
        let Err(error) = refused else {
            panic!("write through a link into the root must refuse");
        };
        assert!(
            error.contains("must not be inside the store root"),
            "unexpected refusal: {error}"
        );
        // Nothing landed in the root: no object, and the temp file the
        // write created there was removed again.
        assert!(
            fs::read_dir(&root).expect("read root").next().is_none(),
            "the refused write must leave the root empty"
        );
        // The export directory holds only the link itself: no temp file
        // leaked outside the root either.
        let mut entries: Vec<_> = fs::read_dir(&outside)
            .expect("read export")
            .map(|entry| entry.expect("export entry").file_name())
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from("link")],
            "the refused write must leave no temp file behind"
        );

        // Control: the same bytes to a genuinely outside path succeed.
        let control = outside.join("out.ainf");
        write_output_checked(
            Some(control.to_str().expect("control path")),
            b"retrieved image",
            Some(root.to_str().expect("root path")),
            None,
        )
        .expect("control write");
        assert_eq!(
            fs::read(&control).expect("control read"),
            b"retrieved image".to_vec()
        );
    }

    /// R2-INF-CLI-03 rework 2 (F2): the `store get` write path goes
    /// through `store_get_output`, so the forbidden root is passed into
    /// `write_output`'s re-check. This pins the HELPER: if the helper
    /// stopped passing the root (or the re-check were removed), the write
    /// through the link would succeed and this test would fail at the
    /// refusal assertion. It does NOT pin the call site -- a refactor
    /// that bypasses the helper, or passes `None` at the `store get`
    /// arm, still passes this test (CAND-R2-INF-CLI03-R3-F1; probe:
    /// checks-log runs 03/05/06). The call-site pin is the run()-level
    /// e2e test in tests/cli_tests.rs that arms the
    /// `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` seam. The link is the
    /// deterministic stand-in for a destination directory swapped into
    /// the root after the pre-write check, exactly as in the rework-1
    /// unit test -- the difference is the call under test: the helper
    /// `store get` actually uses, not `write_output` called directly.
    /// The call goes through `store_get_output_checked` with
    /// `expected: None` (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F1), so the
    /// ambient seam cannot refuse it -- the helper and the re-check are
    /// what this test pins, not the seam.
    #[test]
    fn store_get_output_refuses_a_write_through_a_link_into_the_root() {
        let dir = temp_dir("store-get-output-forbidden-root");
        let root = dir.path.join("store");
        fs::create_dir_all(&root).expect("forbidden root");
        let outside = dir.path.join("export");
        fs::create_dir_all(&outside).expect("export dir");
        link_dir(&root, &outside.join("link"));

        let through_link = outside.join("link").join("out.ainf");
        let refused = store_get_output_checked(
            root.to_str().expect("root path"),
            Some(through_link.to_str().expect("output path")),
            b"retrieved image",
            None,
        );
        let Err(error) = refused else {
            panic!("store_get_output through a link into the root must refuse");
        };
        assert!(
            error.contains("must not be inside the store root"),
            "unexpected refusal: {error}"
        );
        assert!(
            fs::read_dir(&root).expect("read root").next().is_none(),
            "the refused write must leave the root empty"
        );

        // Control: the same bytes to a genuinely outside path, through
        // the same helper, succeed -- the helper does not over-refuse.
        let control = outside.join("out.ainf");
        store_get_output_checked(
            root.to_str().expect("root path"),
            Some(control.to_str().expect("control path")),
            b"retrieved image",
            None,
        )
        .expect("control write");
        assert_eq!(
            fs::read(&control).expect("control read"),
            b"retrieved image".to_vec()
        );
    }

    /// CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F1: the lib unit tests are
    /// hermetic to the ambient store-root seam. Before this fix, an
    /// exported `ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT` made the two
    /// containment tests above fail: `write_output` read the seam and
    /// refused before the containment re-check, so the assertion on
    /// "must not be inside the store root" never ran (row-1267 probe
    /// P0: 2 passed, 2 failed). The containment tests now call the
    /// `*_checked` variants with `expected: None`, so they never
    /// consult the seam; this test proves it by re-running exactly
    /// those tests in a child process -- this test binary, via
    /// `std::env::current_exe` -- with the variable armed to an
    /// unrelated root, and asserting the child passes them. The child
    /// is filtered with `--exact` to the test names below: the filter
    /// must NOT match this test itself, or the child would spawn its
    /// own children forever. On Unix the filter also covers the
    /// temp-name test (`write_output_succeeds_when_the_predictable_
    /// temp_names_are_occupied`), which calls `write_output` in-process
    /// too; on Windows that test does not exist (`#[cfg(unix)]`), so
    /// the child reports 2 passed there and 3 on Unix. The seam wiring
    /// itself -- the outer `write_output` reading the variable -- is
    /// pinned by the run()-level e2e tests in tests/cli_tests.rs, not
    /// here.
    #[test]
    fn lib_unit_tests_are_hermetic_to_the_ambient_store_root_seam() {
        let dir = temp_dir("hermetic-gate-root");
        let armed = dir.path.join("armed-root");
        fs::create_dir_all(&armed).expect("armed root");
        let exe = std::env::current_exe().expect("current test binary");
        let output = std::process::Command::new(exe)
            .env("ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT", &armed)
            .args([
                "--exact",
                "tests::write_output_refuses_a_temp_whose_real_parent_is_the_forbidden_root",
                "tests::store_get_output_refuses_a_write_through_a_link_into_the_root",
                "tests::write_output_succeeds_when_the_predictable_temp_names_are_occupied",
            ])
            .output()
            .expect("spawn child test binary");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child suite with the seam armed must pass.\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        // The child reports exactly the filtered tests: 2 on Windows,
        // 3 on Unix (the temp-name test is Unix-only).
        #[cfg(unix)]
        let expected_summary = "3 passed; 0 failed";
        #[cfg(not(unix))]
        let expected_summary = "2 passed; 0 failed";
        assert!(
            stdout.contains(expected_summary),
            "child must report the containment tests passing ({expected_summary}).\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    /// CAND-R2-INF-CLI02-R1-F5-R1-L6: `escape_note_arg` escapes every
    /// control character so a path interpolated into a stderr note can
    /// never split the note into two lines or forge a `note:` line, and
    /// leaves every other character -- including the backslash in a
    /// Windows path and any quotes -- byte-identical, so the L4 pin
    /// (`stderr_notes_are_pinned_on_a_normal_handle`) keeps passing
    /// unchanged on normal paths.
    #[test]
    fn escape_note_arg_escapes_controls_and_leaves_normal_paths_alone() {
        // Normal paths are untouched (identity for control-free strings).
        assert_eq!(escape_note_arg("app.ainf"), "app.ainf");
        assert_eq!(
            escape_note_arg(r"C:\Users\Usuario\AppData\Local\Temp\app2.ainf"),
            r"C:\Users\Usuario\AppData\Local\Temp\app2.ainf"
        );
        assert_eq!(escape_note_arg("a\"b\\c"), "a\"b\\c");
        // The short forms.
        assert_eq!(escape_note_arg("a\nb"), r"a\nb");
        assert_eq!(escape_note_arg("a\rb"), r"a\rb");
        assert_eq!(escape_note_arg("a\tb"), r"a\tb");
        // The rest get `\u{xx}`: ESC, DEL, NUL, and a C1 control.
        assert_eq!(escape_note_arg("a\u{1b}b"), r"a\u{1b}b");
        assert_eq!(escape_note_arg("a\u{7f}b"), r"a\u{7f}b");
        assert_eq!(escape_note_arg("a\u{0}b"), r"a\u{0}b");
        assert_eq!(escape_note_arg("a\u{85}b"), r"a\u{85}b");
        // A forged note smuggled inside a path escapes to a single line.
        assert_eq!(
            escape_note_arg("out\nnote: verified self-consistent signature; signer NOT pinned"),
            r"out\nnote: verified self-consistent signature; signer NOT pinned"
        );
        // No line break or ESC survives the escaping.
        let escaped = escape_note_arg("x\ny\rz\u{1b}w");
        assert!(
            !escaped.contains('\n'),
            "escaped form must hold no LF: {escaped}"
        );
        assert!(
            !escaped.contains('\r'),
            "escaped form must hold no CR: {escaped}"
        );
        assert!(
            !escaped.contains('\u{1b}'),
            "escaped form must hold no ESC: {escaped}"
        );
    }

    /// CAND-R2-INF-CLI03-R3-F1-R1-L2: the seam pins the store root, not
    /// `Some(_)`. The comparison is a pure function (no environment
    /// read) so it is unit-testable without setting a process-wide
    /// variable -- lib tests run in parallel in one process, and a test
    /// that set the seam variable would change what every concurrent
    /// `write_output` call sees. The `write_output` wiring itself is
    /// pinned by the run()-level e2e tests in tests/cli_tests.rs, which
    /// arm the seam on the child process only.
    #[test]
    fn forbidden_root_matches_expected_pins_the_store_root() {
        let dir = temp_dir("forbidden-root-matches-expected");
        let root = dir.path.join("store");
        fs::create_dir_all(&root).expect("expected root");
        let expected = root.to_str().expect("root path");
        // The root itself, and spellings of the same directory, match.
        assert!(forbidden_root_matches_expected(Some(expected), expected));
        let with_trailing_separator = format!("{expected}/");
        assert!(forbidden_root_matches_expected(
            Some(&with_trailing_separator),
            expected
        ));
        let with_dot_dot = dir.path.join("store").join("..").join("store");
        assert!(forbidden_root_matches_expected(
            Some(with_dot_dot.to_str().expect("dot-dot path")),
            expected
        ));
        // A missing root, and every wrong root from the finding, refuse.
        assert!(!forbidden_root_matches_expected(None, expected));
        assert!(!forbidden_root_matches_expected(Some(""), expected));
        // `.` and `""` resolve against the working directory, which is
        // the crate root under `cargo test` -- never the store under the
        // temp dir.
        assert!(!forbidden_root_matches_expected(Some("."), expected));
        assert!(!forbidden_root_matches_expected(
            Some("/nonexistent"),
            expected
        ));
        let stale = dir.path.join("old-store");
        assert!(!forbidden_root_matches_expected(
            Some(stale.to_str().expect("stale path")),
            expected
        ));
        let unrelated = dir.path.join("unrelated");
        assert!(!forbidden_root_matches_expected(
            Some(unrelated.to_str().expect("unrelated path")),
            expected
        ));
    }

    /// CAND-R2-INF-CLI03-R3-F3-R1-A2: the pre-rename seam
    /// (`temp_file_still_ours`) pins the temp file's identity. The race
    /// itself -- a swap between creation and rename inside
    /// `write_output` -- has no hook a test can drive deterministically,
    /// so these tests pin the exact check the rename path calls, in
    /// every substitution shape the finding names: an untouched temp
    /// still passes, a rename-away plus a planted file refuses, a
    /// rename-away plus a planted symlink refuses, and a missing temp
    /// refuses. A wrong identity (another file's `(dev, ino)`) refuses
    /// too, so the check compares identities, not mere existence. A
    /// hard link to the same file passes: it IS the same file, same
    /// bytes, so publishing it is not a substitution. On Windows the
    /// check does not exist (no stable file identity), so this test is
    /// Unix-only.
    #[cfg(unix)]
    #[test]
    fn temp_file_identity_check_pins_the_created_temp_file() {
        let dir = temp_dir("temp-identity-check");
        let temp = dir.path.join(".out.ainf.tmp.123.456");
        let file = fs::File::create_new(&temp).expect("create temp");
        let identity = temp_file_identity(&file).expect("identity");
        // Untouched: the check passes.
        assert!(temp_file_still_ours(&temp, identity));
        // A wrong identity -- another file's (dev, ino) -- refuses, so
        // the check compares identities, not mere existence.
        let other = dir.path.join("other");
        let other_file = fs::File::create_new(&other).expect("create other");
        let other_identity = temp_file_identity(&other_file).expect("other identity");
        assert_ne!(
            identity, other_identity,
            "test setup: distinct files share no identity"
        );
        assert!(!temp_file_still_ours(&temp, other_identity));
        drop(other_file);
        // A hard link to the same file passes: same inode, same bytes.
        let hard = dir.path.join("hard-link");
        fs::hard_link(&temp, &hard).expect("hard link");
        assert!(temp_file_still_ours(&hard, identity));
        // Rename-away plus a planted file at the same name refuses: the
        // planted file has a different inode.
        let stash = dir.path.join("stashed-temp");
        fs::rename(&temp, &stash).expect("rename temp away");
        fs::write(&temp, b"attacker bytes").expect("plant file");
        assert!(!temp_file_still_ours(&temp, identity));
        // Rename-away plus a planted symlink at the same name refuses:
        // the check sees the link, not its target.
        fs::remove_file(&temp).expect("remove planted file");
        std::os::unix::fs::symlink(&stash, &temp).expect("plant symlink");
        assert!(!temp_file_still_ours(&temp, identity));
        // A missing temp refuses.
        fs::remove_file(&temp).expect("remove planted symlink");
        assert!(!temp_file_still_ours(&temp, identity));
        drop(file);
    }

    /// CAND-R2-INF-CLI03-R3-F3-R1-A3: the temp-name slots are not
    /// enumerable from observable quantities. Before this fix the seed
    /// was `subsec_nanos` alone, so a co-writer who could observe the
    /// pid (any local user can), knew the slot counter starts at 0 in a
    /// fresh process and advances by one per attempt, and could bracket
    /// the victim's call to a narrow window around a chosen instant --
    /// the attacker triggers the victim, or the victim runs on a
    /// schedule -- could pre-create every name the write would try and
    /// force `cannot create a temporary output file`. The probe is that
    /// attack, run against `write_output` itself: occupy the whole name
    /// set for a 77-microsecond window around a chosen instant,
    /// spin-wait to the instant, and call. Pre-fix this test FAILS with
    /// exactly that error (Linux probe runs P1/P2); post-fix it passes,
    /// because the seed mixes the full clock, the pid, and a
    /// per-process sequence (`temp_name_seed`, the
    /// `Store::scratch_seed` construction), so the 64 names the write
    /// tries are 64-bit values the attacker cannot enumerate for any
    /// call time -- the pre-created set is the old scheme's names for
    /// this call, and the new scheme never tries them (collision
    /// probability ~64 x 77,576 / 2^64).
    ///
    /// Unix-only (`#[cfg(unix)]`): the timed pre-creation is only
    /// practical where file creation is cheap. On Linux (Docker
    /// rust:1.99) the window costs ~77,576 files in well under a
    /// second, and the diagnostic (diag.rs, checks-log RUN 03) measured
    /// the call-start -> clock-read latency at p50 8.9us / p95 12.7us /
    /// max 44.8us with the spin-wait overshoot spiking to ~43us
    /// (target -> clockread max 56us observed) -- the window's far edge
    /// at target + 75us covers that with margin, and the self-check
    /// below (50us of room) discards an attempt whose call started too
    /// late. On Windows the same window would cost ~20s of creation
    /// plus ~9s of removal per run (file creation there measures
    /// ~260us/file, RUN 02b diagnosis; the entry latency is 10-34us,
    /// so a 10us window never reproduced -- the seed read lands past
    /// its far edge), and the test would be timing-sensitive under
    /// load; the fix itself is platform-independent (the same
    /// `temp_name_seed` on every platform), the mechanism is proven on
    /// Linux where the attack is practical, and the Windows binary gets
    /// the identical fix verified by the full Windows regression. The
    /// window is 77 microseconds wide ([target - 2us, target + 75us])
    /// plus a 512-slot margin for the process-wide `SLOT` counter (it
    /// advances by one per `write_output` attempt anywhere in this
    /// process; this binary makes only a handful of such calls, so 512
    /// is an order of magnitude of margin): about 77,576 files. The
    /// call is placed inside the window by a spin-wait; each attempt
    /// self-checks that the call started inside the window with 50us
    /// of room for the clock read, and retries (up to 5) if a slow
    /// machine or a scheduling hiccup misplaces it, so a pass is never
    /// vacuous: the test only calls `write_output` when the call is
    /// provably inside the pre-created old-scheme name set. The
    /// pre-creation mirrors the production format string exactly
    /// (`.{name}.tmp.{pid}.{slot}`); the pre-fix probe run is the
    /// evidence the mirror is exact -- a wrong format would not block
    /// the old scheme and the probe would not reproduce.
    /// The call goes through `write_output_checked` with `expected: None`
    /// (CAND-R2-INF-CLI03-R3-F1-R1-L4-R1-F1), so the ambient seam cannot
    /// refuse it on Unix either -- the temp-name behaviour is what this
    /// test pins, not the seam.
    #[cfg(unix)]
    #[test]
    fn write_output_succeeds_when_the_predictable_temp_names_are_occupied() {
        const WINDOW_BEFORE_NANOS: u64 = 2_000;
        const WINDOW_AFTER_NANOS: u64 = 75_000;
        const SLOT_MARGIN: u64 = 512;
        const ATTEMPTS: usize = 5;
        let dir = temp_dir("temp-name-slot-dos");
        let name = "out.ainf";
        let pid = std::process::id();
        for attempt in 1..=ATTEMPTS {
            let attempt_dir = dir.path.join(format!("attempt-{attempt}"));
            fs::create_dir_all(&attempt_dir).expect("attempt dir");
            // Pick a target ~6s out, mid-second so the window cannot
            // wrap the second boundary; 6s leaves headroom for the
            // pre-creation even on a slow filesystem.
            let base = std::time::SystemTime::now() + std::time::Duration::from_secs(6);
            let sub = base
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .subsec_nanos();
            let adjust = if sub < 300_000_000 {
                300_000_000 - sub
            } else if sub > 700_000_000 {
                1_000_000_000 - sub + 300_000_000
            } else {
                0
            };
            let target = base + std::time::Duration::from_nanos(u64::from(adjust));
            let target_nanos = target
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos() as u64;
            let lo_sub = (target_nanos - WINDOW_BEFORE_NANOS) % 1_000_000_000;
            let hi_sub = (target_nanos + WINDOW_AFTER_NANOS) % 1_000_000_000;
            // Occupy every old-scheme name for the window, plus the SLOT
            // margin and the 64 attempts: [lo_sub, hi_sub + 512 + 63].
            let first = lo_sub;
            let last = hi_sub + SLOT_MARGIN + 63;
            let mut created = 0u64;
            for slot in first..=last {
                let path = attempt_dir.join(format!(".{name}.tmp.{pid}.{slot}"));
                fs::File::create_new(&path).expect("pre-create temp name");
                created += 1;
            }
            // Spin-wait to the target, then call immediately: the clock
            // read inside `write_output` lands within microseconds of
            // the target, inside the occupied window.
            while std::time::SystemTime::now() < target {
                std::hint::spin_loop();
            }
            let before = std::time::SystemTime::now();
            let before_sub = before
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .subsec_nanos() as u64;
            // Self-check: the call must start inside the window with at
            // least 50us of room for the clock read (the measured
            // entry latency peaks at ~45us); otherwise this attempt
            // proves nothing -- discard it and retry.
            if before_sub < lo_sub || before_sub + 50_000 > hi_sub {
                eprintln!(
                    "A3 probe attempt {attempt}: call started outside the window (before_sub={before_sub}, window=[{lo_sub}, {hi_sub}]); retrying"
                );
                let _ = fs::remove_dir_all(&attempt_dir);
                if attempt == ATTEMPTS {
                    panic!(
                        "test setup: the call could not be placed inside the pre-created window after {ATTEMPTS} attempts"
                    );
                }
                continue;
            }
            let output = attempt_dir.join(name);
            let result = write_output_checked(
                Some(output.to_str().expect("output path")),
                b"retrieved image",
                None,
                None,
            );
            match result {
                Ok(()) => {
                    assert_eq!(
                        fs::read(&output).expect("output read"),
                        b"retrieved image".to_vec()
                    );
                    eprintln!(
                        "A3 probe attempt {attempt}: write succeeded with {created} predictable names occupied (window [{lo_sub}, {hi_sub}], pid {pid}, before_sub={before_sub})"
                    );
                    return;
                }
                Err(error) => {
                    panic!(
                        "write_output failed with {created} predictable temp names occupied (attempt {attempt}, window [{lo_sub}, {hi_sub}], pid {pid}, before_sub={before_sub}): {error}"
                    );
                }
            }
        }
        unreachable!("attempt loop always returns or panics");
    }
}
