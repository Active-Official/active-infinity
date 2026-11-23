//! Performance and availability budgets.
//!
//! These are deliberately generous: the point is to catch a super-linear
//! regression or an unbounded allocation, not to benchmark a specific machine.
//! Numbers and methodology live in `docs/spec/performance.md`.

use std::time::{Duration, Instant};

use active_infinity::{encode, validate, InfinityModule, Inode};

fn wide(fields: u32) -> InfinityModule {
    let mut module = InfinityModule::new();
    let mut table = Vec::with_capacity(fields as usize);
    for index in 0..fields {
        let node = module.push(Inode::Int(index as i64));
        table.push((format!("f{index:05}"), node));
    }
    let root = module.push(Inode::Table { fields: table });
    module.set_root(Some(root));
    module
}

fn measure(bytes: &[u8], runs: u32) -> Duration {
    let start = Instant::now();
    for _ in 0..runs {
        validate(bytes).expect("valid image");
    }
    start.elapsed() / runs
}

#[test]
fn validation_scales_linearly() {
    let small = encode(&wide(1_000)).expect("small");
    let large = encode(&wide(20_000)).expect("large");
    assert!(validate(&small).is_ok());
    assert!(validate(&large).is_ok());
    let t_small = measure(&small, 5);
    let t_large = measure(&large, 3);
    // 20x the nodes must not cost 60x the time. The generous factor tolerates a
    // noisy CI runner while still catching quadratic traversal.
    let budget = t_small * 60 + Duration::from_millis(100);
    assert!(
        t_large <= budget,
        "validation scaled worse than linear: 1k={t_small:?} 20k={t_large:?}"
    );
}

#[test]
fn hostile_rejection_is_bounded() {
    let bomb = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/invalid/count_bomb.ainf"),
    )
    .expect("vector");
    let start = Instant::now();
    for _ in 0..1_000 {
        assert!(validate(&bomb).is_err());
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "1000 count-bomb rejections took {:?}",
        start.elapsed()
    );
}

/// Resident set size of this process, in KiB. XPL-INF-07: the test exists
/// on every platform — Linux reads /proc, Windows reads the Working Set,
/// macOS reads `ps`. A helper that cannot measure must fail closed, not
/// return a number that would pass vacuously.
#[cfg(target_os = "linux")]
fn rss_kib() -> u64 {
    let statm = std::fs::read_to_string("/proc/self/statm").expect("statm");
    let pages: u64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
    pages * 4
}

/// Working Set — the Windows RSS equivalent — of this process, in KiB.
#[cfg(target_os = "windows")]
fn rss_kib() -> u64 {
    let script = format!("(Get-Process -Id {}).WorkingSet64", std::process::id());
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("spawn powershell");
    assert!(
        output.status.success(),
        "Get-Process failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let bytes: u64 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("WorkingSet64 is a number");
    bytes / 1024
}

/// Resident set size of this process, in KiB (`ps` reports KiB already).
#[cfg(target_os = "macos")]
fn rss_kib() -> u64 {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("spawn ps");
    assert!(
        output.status.success(),
        "ps failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("rss is a number")
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn rss_kib() -> u64 {
    // No memory query exists for this platform; fail closed with the
    // documented reason rather than returning a number that would pass.
    panic!(
        "XPL-INF-07: no RSS measurement exists for this target; the growth budget is untested here"
    );
}

#[test]
fn repeated_validation_does_not_grow_rss() {
    let image = encode(&wide(2_000)).expect("image");
    for _ in 0..1_000 {
        validate(&image).expect("warmup");
    }
    let before = rss_kib();
    for _ in 0..20_000 {
        validate(&image).expect("cycle");
    }
    let after = rss_kib();
    assert!(
        after < before + 65_536,
        "RSS grew from {before} KiB to {after} KiB over 20k validations"
    );
}

#[test]
fn projection_budget_fails_fast_on_a_shared_dag() {
    let mut module = InfinityModule::new();
    let mut current = module.push(Inode::Int(1));
    for _ in 0..24 {
        let left = module.push(Inode::Ref(current));
        let right = module.push(Inode::Ref(current));
        current = module.push(Inode::Table {
            fields: vec![("l".into(), left), ("r".into(), right)],
        });
    }
    module.set_root(Some(current));
    let start = Instant::now();
    let error = active_infinity::to_protobuf(&module).expect_err("budget must fire");
    // A budget is a limit, like the byte and redaction ceilings beside it; only
    // the depth refusal is an encoding fault (`docs/spec/projection.md` §5).
    assert_eq!(error.code(), "infinity/limit");
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "the budget fired after {:?}",
        start.elapsed()
    );
}

/// N interpolated secrets (N distinct fragment sources, one literal part
/// each) plus N labels, none of which contains any fragment -- the shape
/// the audit measured at ~42 s for 32k x 32k on the base (release).
fn fragment_heavy_module(n: usize) -> InfinityModule {
    use active_infinity::InterpPart;
    let mut module = InfinityModule::new();
    let mut elements = Vec::with_capacity(n);
    let mut fields = Vec::with_capacity(n);
    for i in 0..n {
        let name = module.push(Inode::Str(format!("v{i:05}")));
        let interp = module.push(Inode::Interpolate {
            parts: vec![
                InterpPart::Literal(format!("frag-{i:05}-xx")),
                InterpPart::Expr(name),
            ],
        });
        let secret_ref = module.push(Inode::SecretRef { locator: interp });
        elements.push(secret_ref);
        let label_node = module.push(Inode::Int(i as i64));
        fields.push((format!("lbl-{i:05}-qqqq"), label_node));
    }
    let secrets = module.push(Inode::Array { elements });
    let table = module.push(Inode::Table { fields });
    let root = module.push(Inode::Table {
        fields: vec![
            ("secrets".to_string(), secrets),
            ("labels".to_string(), table),
        ],
    });
    module.set_root(Some(root));
    module
}

#[test]
fn fragment_scan_is_budgeted() {
    // CAND-CANON03-NF-R1-F1: the fragment veto used to cost labels x
    // fragments of substring scans with no budget -- a 16k x 16k module
    // spent ~17 s in `encode` on the base (release; ~3 min in debug).
    // The veto now shares one cumulative scan budget, so the same shape
    // is refused with `infinity/limit` (kind "fragment scan") after a
    // fraction of a second of scanning. The error assertion is what
    // catches a missing budget in either mode (unbudgeted, the encode
    // succeeds); the time bound pins the fast failure in debug, where
    // the unbudgeted shape costs minutes, with margin for a slow
    // runner -- it is deliberately generous, not a benchmark.
    let module = fragment_heavy_module(16_000);
    let start = Instant::now();
    let error = encode(&module).expect_err("the fragment scan must hit its budget");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    assert!(
        error.to_string().contains("fragment scan"),
        "the refusal must name the fragment scan: {error}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "the budget fired after {:?}",
        start.elapsed()
    );
}

#[test]
fn stream_reassembly_rejects_truncation_in_bounded_time() {
    use active_infinity::stream::{decode_stream, StreamEncoder};

    let module = wide(2_000);
    let stream = StreamEncoder::new(&module, 256).expect("stream").to_bytes();
    let truncated = &stream[..stream.len() / 2];
    let start = Instant::now();
    for _ in 0..200 {
        assert!(decode_stream(truncated).is_err());
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "200 truncated stream decodes took {:?}",
        start.elapsed()
    );
}

#[test]
fn heap_pass_with_many_distinct_fragments_still_encodes() {
    // CAND-R2-INF-CANON03-NF-R1-F1-R1-F1: one interpolation with
    // 32,000 distinct 3-byte literals and no stored labels. The heap
    // pass sees an empty string heap, so nothing can veto -- but the
    // pre-fix dedup/multiplicity loops still cost O(k^2) (the L6
    // review measured 5.4 s for this shape at the unit level). The
    // encode + decode round trip must succeed in bounded time, and
    // the new one-unit-per-fragment grouping charge (32,000 units)
    // must not refuse a legitimate module. The 30 s bound is
    // generous, not a benchmark; the unit tests pin the fix itself.
    use active_infinity::InterpPart;
    let mut module = InfinityModule::new();
    let parts: Vec<InterpPart> = (0..32_000)
        .map(|i| {
            InterpPart::Literal(
                String::from_utf8(vec![
                    32u8 + ((i >> 10) as u8),
                    32u8 + (((i >> 5) & 31) as u8),
                    32u8 + ((i & 31) as u8),
                ])
                .unwrap(),
            )
        })
        .collect();
    let interp = module.push(Inode::Interpolate { parts });
    let secret_ref = module.push(Inode::SecretRef { locator: interp });
    let root = module.push(Inode::Array {
        elements: vec![secret_ref],
    });
    module.set_root(Some(root));
    let start = Instant::now();
    let image = encode(&module).expect("32k distinct fragments still encode");
    let decoded = active_infinity::decode(&image).expect("round trip decodes");
    assert_eq!(
        active_infinity::encode(&decoded).expect("re-encode"),
        image,
        "decode must re-encode to the same image"
    );
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "32k-fragment round trip took {:?}",
        start.elapsed()
    );
}

/// N interpolated secrets (one 1-byte literal each) plus N labels --
/// the below-floor shape: every fragment is below every floor, so
/// pre-fix each label iterated all fragments twice with zero budget
/// charge (CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1).
fn below_floor_fragment_heavy_module(n: usize) -> InfinityModule {
    use active_infinity::InterpPart;
    let mut module = InfinityModule::new();
    let mut elements = Vec::with_capacity(n);
    let mut fields = Vec::with_capacity(n);
    for i in 0..n {
        let name = module.push(Inode::Str(format!("v{i:05}")));
        let interp = module.push(Inode::Interpolate {
            parts: vec![InterpPart::Literal("a".to_string()), InterpPart::Expr(name)],
        });
        let secret_ref = module.push(Inode::SecretRef { locator: interp });
        elements.push(secret_ref);
        let label_node = module.push(Inode::Int(i as i64));
        fields.push((format!("lbl-{i:05}-qqqq"), label_node));
    }
    let secrets = module.push(Inode::Array { elements });
    let table = module.push(Inode::Table { fields });
    let root = module.push(Inode::Table {
        fields: vec![
            ("secrets".to_string(), secrets),
            ("labels".to_string(), table),
        ],
    });
    module.set_root(Some(root));
    module
}

#[test]
fn below_floor_fragments_are_charged_end_to_end() {
    // CAND-R2-INF-CANON03-NF-R1-F1-R1-L6-R1-F1: the reviewer's probe
    // (release) measured k=5,000/N=5,000 at 37.5 ms and k=20,000/
    // N=50,000 at 1.62 s with `encode` returning Ok -- the veto
    // never refused because below-floor iteration was never charged.
    // At the row's k=20k / 20k-label scale the encode must now
    // refuse with `infinity/limit` (kind "fragment scan") after a
    // fraction of a second of veto work: each label charges
    // 20,000 x 14 bytes in each of the two passes, so the 256 MiB
    // budget is spent after a few hundred labels. The time bound
    // pins the fast failure in debug, where the unbudgeted shape
    // costs the full 2 x k x N len checks, with margin for a slow
    // runner -- it is deliberately generous, not a benchmark.
    let module = below_floor_fragment_heavy_module(20_000);
    let start = Instant::now();
    // NOTE: assert on a bool, never `expect_err` on the encode
    // result -- on failure that would Debug-print the whole 5.5 MB
    // image as decimal bytes into the test output (leg p1b grew to
    // 18,508,027 bytes that way before this was fixed).
    let result = encode(&module);
    assert!(
        result.is_err(),
        "the below-floor scan must hit its budget (encode returned Ok)"
    );
    let error = result.unwrap_err();
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    assert!(
        error.to_string().contains("fragment scan"),
        "the refusal must name the fragment scan: {error}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "the budget fired after {:?}",
        start.elapsed()
    );
    // Control (no over-refusal): a small below-floor module still
    // encodes, validates, and decodes.
    let small = below_floor_fragment_heavy_module(100);
    let image = encode(&small).expect("100 one-byte fragments still encode");
    assert!(validate(&image).is_ok());
    assert!(active_infinity::decode(&image).is_ok());
}
