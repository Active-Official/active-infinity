//! R2-INF-IR-01: the `Debug` large-module gate must account for blob,
//! extension and secret payloads, not just counted strings.
//!
//! Before the fix the gate called `string_bytes()`, which counts only strings
//! reachable via `Inode::strings()` plus binding / annotation / provenance
//! text — a single 2 MiB blob (1 node, 24 counted bytes) took the full-print
//! path and cloned the whole payload just to print its length. The gate now
//! calls `decoded_payload_bytes()`, which additionally counts blob payloads,
//! secret bytes and extension payloads. The 1 MiB threshold and the 65,536
//! node-count branch are unchanged; the gate is strict `>`.

use active_infinity::{InfinityModule, Inode, SecretBytes};

/// The gate threshold: `decoded_payload_bytes() > (1 << 20)` prints a summary.
const MIB: u64 = 1 << 20;
/// `media_type` of the test blobs; 24 bytes, counted by both accounting fns.
const MEDIA: &str = "application/octet-stream";

/// A module holding a single materialised blob; `size` matches the payload
/// length, mirroring `tests/inf11_blobkey_tests.rs`.
fn blob_module(payload_len: usize) -> InfinityModule {
    let payload = vec![0xABu8; payload_len];
    let mut module = InfinityModule::new();
    let blob = module.push(Inode::Blob {
        hash: [0u8; 32],
        size: payload.len() as u64,
        tainted: false,
        media_type: MEDIA.to_string(),
        payload: Some(payload),
    });
    module.set_root(Some(blob));
    module
}

/// (a) A blob-heavy module (2 MiB payload, 1 node, 24 counted string bytes)
/// must print the `"large module"` summary instead of cloning the payload.
#[test]
fn blob_heavy_module_prints_large_module_summary() {
    let module = blob_module(2 * 1024 * 1024);
    assert_eq!(module.string_bytes(), MEDIA.len() as u64);
    assert!(module.decoded_payload_bytes() > MIB);
    let text = format!("{module:?}");
    assert!(text.contains("large module"), "{text}");
    assert!(
        !text.contains("2097152 bytes"),
        "summary must not print the payload: {text}"
    );
    assert!(
        text.len() < 1_024,
        "summary must stay short: {} bytes",
        text.len()
    );
}

/// (b) An extension-heavy module (extension payload over 1 MiB) must print
/// the summary: extension payloads are invisible to `string_bytes()`.
#[test]
fn extension_heavy_module_prints_large_module_summary() {
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Int(1));
    module.set_root(Some(root));
    module.add_extension(7, vec![0xCDu8; 2 * 1024 * 1024]);
    assert_eq!(module.string_bytes(), 0);
    assert!(module.decoded_payload_bytes() > MIB);
    let text = format!("{module:?}");
    assert!(text.contains("large module"), "{text}");
    assert!(
        text.len() < 1_024,
        "summary must stay short: {} bytes",
        text.len()
    );
}

/// (c) A secret-heavy module (`Secret` bytes over 1 MiB) must print the
/// summary: `Inode::Secret` contributes nothing to `string_bytes()`.
#[test]
fn secret_heavy_module_prints_large_module_summary() {
    let mut module = InfinityModule::new();
    let secret = module.push(Inode::Secret(SecretBytes::new(vec![
        0xEFu8;
        2 * 1024 * 1024
    ])));
    module.set_root(Some(secret));
    assert_eq!(module.string_bytes(), 0);
    assert!(module.decoded_payload_bytes() > MIB);
    let text = format!("{module:?}");
    assert!(text.contains("large module"), "{text}");
    assert!(
        text.len() < 1_024,
        "summary must stay short: {} bytes",
        text.len()
    );
}

/// (d) Boundary EXACT: `decoded_payload_bytes()` exactly `1 << 20` takes the
/// FULL path — the gate is strict `>`. The blob payload is `1 MiB` minus the
/// 24 counted media-type bytes, so the total is exactly `1 MiB`.
#[test]
fn exactly_one_mib_of_payload_takes_full_debug_path() {
    let payload_len = (MIB as usize) - MEDIA.len();
    let module = blob_module(payload_len);
    assert_eq!(module.string_bytes(), MEDIA.len() as u64);
    assert_eq!(module.decoded_payload_bytes(), MIB);
    let text = format!("{module:?}");
    assert!(
        !text.contains("large module"),
        "exactly 1 MiB must take the full path: {text}"
    );
    assert!(
        text.contains("1048552 bytes"),
        "full debug must show the payload length: {text}"
    );
}

/// (e) Boundary +1: one byte over `1 MiB` prints the summary.
#[test]
fn one_mib_plus_one_byte_prints_large_module_summary() {
    let payload_len = (MIB as usize) - MEDIA.len() + 1;
    let module = blob_module(payload_len);
    assert_eq!(module.decoded_payload_bytes(), MIB + 1);
    let text = format!("{module:?}");
    assert!(text.contains("large module"), "{text}");
    assert!(
        text.len() < 1_024,
        "summary must stay short: {} bytes",
        text.len()
    );
}

/// (f) Just under 1 MiB prints full debug AND shows the blob payload length.
#[test]
fn just_under_one_mib_prints_full_debug_with_payload_length() {
    let payload_len = (MIB as usize) - MEDIA.len() - 1024;
    let module = blob_module(payload_len);
    assert_eq!(module.decoded_payload_bytes(), MIB - 1024);
    let text = format!("{module:?}");
    assert!(
        !text.contains("large module"),
        "under 1 MiB must take the full path: {text}"
    );
    assert!(
        text.contains("1047528 bytes"),
        "full debug must show the payload length: {text}"
    );
}

/// (g) Exact-difference pin on a mixed module (strings + blob + secret +
/// extension): `decoded_payload_bytes()` exceeds `string_bytes()` by exactly
/// the payload bytes the gate used to ignore. This proves
/// `decoded_payload_bytes() >= string_bytes()` for every module, so the gate
/// switch can only move modules full-path -> summary-path, never the reverse.
#[test]
fn decoded_payload_bytes_equals_string_bytes_plus_payloads() {
    let mut module = InfinityModule::new();
    let text_node = module.push(Inode::Str("hello".to_string()));
    module.set_root(Some(text_node));
    let blob_payload_len = 100usize;
    module.push(Inode::Blob {
        hash: [0u8; 32],
        size: blob_payload_len as u64,
        tainted: false,
        media_type: MEDIA.to_string(),
        payload: Some(vec![0x11u8; blob_payload_len]),
    });
    let secret_len = 7usize;
    module.push(Inode::Secret(SecretBytes::new(vec![0x22u8; secret_len])));
    let extension_len = 13usize;
    module.add_extension(9, vec![0x33u8; extension_len]);

    let string_bytes = module.string_bytes();
    let decoded = module.decoded_payload_bytes();
    // Strings only: "hello" (5) + blob media_type (24). Secrets, blob
    // payloads and extension payloads contribute nothing to `string_bytes()`.
    assert_eq!(string_bytes, 5 + MEDIA.len() as u64);
    assert_eq!(
        decoded,
        string_bytes + blob_payload_len as u64 + secret_len as u64 + extension_len as u64,
        "decoded must exceed string_bytes by exactly the payload bytes"
    );
    assert_eq!(decoded, 5 + MEDIA.len() as u64 + 100 + 7 + 13);
    assert!(decoded >= string_bytes);
}
