//! Regression tests for the decoded-output budget (INF-01, R2-INF-DEC-01).
//!
//! `decode_validated` refuses an image whose materialised form would exceed
//! `Limits::max_decoded_bytes` (default 256 MiB), charging every cloned
//! payload byte per use plus the record struct and tuple slots listed in
//! `check_decoded_budget` — a string referenced by N nodes is charged N
//! times, and a type-enum member is charged once per `SchemaField` that
//! names the type, and the `String` slot of each constraint enum item is
//! charged per item (CAND-R2-INF-DEC-03-R3-F1-R1-F1).
//! `validate_with(verify_canonical:false)` (no materialisation) is
//! unaffected: every image refused here still validates under the lenient
//! check, while default `validate()` refuses an over-budget bomb with
//! `Limit` -- its canonical proof decodes, bounded by `max_decoded_bytes`.
//!
//! The discriminating tests use a tight budget between the naive
//! per-string charge and the true materialised size, so they fail if the
//! accounting ever regresses to counting direct references only.

use active_infinity::{
    decode, decode_with, encode, encode_with_limits, validate, validate_with, Annotation,
    Constraint, DecodeOpts, InfinityModule, InfinityView, Inode, InterpPart, Limits, NodeId,
    ProvEntry, ProvValue, Provenance, SchemaFieldSpec, SecretBytes, TypeSpec, UnitTag,
};

use active_infinity::decode::{
    decode_annotations, decode_annotations_with, decode_provenance, decode_provenance_with,
};

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Bytes in one `String` slot (`size_of::<String>()`, 24 on this 64-bit
/// host). The watched sizes below are derived from it, never hard-coded.
static SLOT_BYTES: usize = std::mem::size_of::<String>();

/// Gross bytes allocated on the measuring thread while counting is on,
/// plus the count of allocations of exactly one, two and five `String`
/// slots (inf_l08_dependents_tests.rs precedent, reused in shape: a
/// counting global allocator delegating to `System`, a thread-local
/// `MEASURING` flag so only the measuring thread's allocations count,
/// and a guard that zeroes the counters on start and clears the flag on
/// drop). One slot is the Pattern/Custom reservation, two slots the
/// two-bound MinMax reservation, five slots the 5-item ENUM reservation
/// (the positive control).
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);
static COUNT_1SLOT: AtomicUsize = AtomicUsize::new(0);
static COUNT_2SLOT: AtomicUsize = AtomicUsize::new(0);
static COUNT_5SLOT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
}

struct CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        MEASURING.with(|measuring| {
            if measuring.get() {
                ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
                let size = layout.size();
                if size == SLOT_BYTES {
                    COUNT_1SLOT.fetch_add(1, Ordering::Relaxed);
                } else if size == 2 * SLOT_BYTES {
                    COUNT_2SLOT.fetch_add(1, Ordering::Relaxed);
                } else if size == 5 * SLOT_BYTES {
                    COUNT_5SLOT.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Turns allocation counting on for this thread; counting stops when the
/// guard is dropped (including on panic), so a failure cannot leak the
/// flag into a later test on the same thread.
struct MeasureGuard;

impl MeasureGuard {
    fn start() -> Self {
        ALLOCATED_BYTES.store(0, Ordering::Relaxed);
        COUNT_1SLOT.store(0, Ordering::Relaxed);
        COUNT_2SLOT.store(0, Ordering::Relaxed);
        COUNT_5SLOT.store(0, Ordering::Relaxed);
        MEASURING.with(|measuring| measuring.set(true));
        MeasureGuard
    }
}

impl Drop for MeasureGuard {
    fn drop(&mut self) {
        MEASURING.with(|measuring| measuring.set(false));
    }
}

/// (gross bytes, allocations of exactly one `String` slot, of exactly two
/// slots, of exactly five slots) on the measuring thread since the guard
/// started.
fn alloc_counts() -> (usize, usize, usize, usize) {
    (
        ALLOCATED_BYTES.load(Ordering::Relaxed),
        COUNT_1SLOT.load(Ordering::Relaxed),
        COUNT_2SLOT.load(Ordering::Relaxed),
        COUNT_5SLOT.load(Ordering::Relaxed),
    )
}

/// `DecodeOpts` identical to the default except for the decoded-bytes budget.
fn with_budget(max_decoded_bytes: u64) -> DecodeOpts {
    DecodeOpts {
        limits: Limits {
            max_decoded_bytes,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    }
}

fn assert_limit(err: &active_infinity::Error) {
    assert_eq!(
        err.code(),
        "infinity/limit",
        "expected infinity/limit, got {err}"
    );
}

/// Unwrap the Err side of a decode result without Debug-printing the Ok side:
/// a flood fixture's Ok value is megabytes of annotations/provenance, and
/// `expect_err` would dump all of it into the test output on failure.
fn assert_refuses<T>(
    result: Result<T, active_infinity::Error>,
    what: &str,
) -> active_infinity::Error {
    match result {
        Ok(_) => panic!("{what}"),
        Err(err) => err,
    }
}

/// One 64 KiB string referenced by `n` `Str` nodes under one array root.
/// The encoder interns the string once, so the image stays small while the
/// decoded form is `n * 64 KiB`.
fn shared_string_image(n: u32) -> Vec<u8> {
    let shared = "s".repeat(64 * 1024);
    let mut module = InfinityModule::new();
    let mut elems = Vec::with_capacity(n as usize);
    for _ in 0..n {
        elems.push(module.push(Inode::Str(shared.clone())));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    // R2-INF-ENC-02 review round 1, F2: encode now enforces the decoded
    // budget too, so a bomb image (5000 x 64 KiB = 327,680,000 decoded
    // bytes) can no longer be built with the default 256 MiB budget --
    // the encode would refuse exactly what these tests pin the decoder
    // refusing. The fixture is built with a raised encode budget
    // (512 MiB) so the DECODE legs under test still have an image to
    // refuse/admit; every decode assertion below still uses its own
    // budget (default, 1 MiB, or 512 MiB) and is unchanged.
    encode_with_limits(
        &module,
        Limits {
            max_decoded_bytes: 512 << 20,
            ..Limits::default()
        },
    )
    .expect("encode shared-string module")
}

#[test]
fn inf01_shared_string_refused_at_default_budget() {
    // W4's 1091x point, scaled past the boundary: 5000 x 64 KiB =
    // 327,680,000 decoded bytes from a ~246 KiB image, over the 256 MiB
    // default budget. The audit's own 852x point (2000 x 64 KiB = 131 MB)
    // is under the absolute default budget and still decodes — the budget
    // bounds absolute output, not the ratio (see the tight-budget test).
    let image = shared_string_image(5000);
    assert!(
        image.len() < 400_000,
        "image must stay small: {}",
        image.len()
    );
    // The bomb image is structurally valid (lenient check). The default
    // `validate()` now also runs the canonical proof (INF-02), and the proof
    // is itself budget-bounded (INF-01): it refuses with the same Limit
    // instead of materialising 327 MB to prove the image — the proof cannot
    // become a decode bomb.
    validate_with(
        &image,
        DecodeOpts {
            verify_canonical: false,
            ..DecodeOpts::default()
        },
    )
    .expect("the bomb image is structurally valid");
    assert_limit(&validate(&image).expect_err("default validate must refuse"));
    assert_limit(&decode(&image).expect_err("default decode must refuse"));
}

#[test]
fn inf01_view_new_refuses_bomb_at_default_budget() {
    // Row 1341 round 2 (review round 1 finding 1, MEDIUM):
    // `InfinityView::new` runs the canonical proof (`Validated::new` with
    // the default `DecodeOpts`, view.rs:83-90), so the bomb is refused at
    // construction with `Limit` -- the zero-copy accessors never get a
    // chance to run.
    let image = shared_string_image(5000);
    assert_limit(
        &InfinityView::new(&image, Limits::default())
            .expect_err("InfinityView::new must refuse the bomb"),
    );
}

#[test]
fn inf01_shared_string_allowed_when_budget_raised() {
    let image = shared_string_image(5000);
    let decoded = decode_with(&image, with_budget(512 << 20)).expect("raised budget decodes");
    let mut decoded_bytes = 0usize;
    for node in decoded.nodes() {
        if let Inode::Str(s) = node {
            decoded_bytes += s.len();
        }
    }
    assert_eq!(decoded_bytes, 5000 * 64 * 1024);
}

#[test]
fn inf01_tight_budget_refuses_modest_amplification() {
    // The audit's 852x point: 2000 x 64 KiB = 131,072,000 decoded bytes.
    // A 1 MiB budget refuses it; the gate trips long before any cloning.
    let image = shared_string_image(2000);
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 131 MB of strings"),
    );
    // ... and the same image still decodes under the default budget.
    assert!(decode(&image).is_ok());
}

#[test]
fn r2_dec01_type_enum_fanout_charged_per_schema_field() {
    // R2-INF-DEC-01, second leg (r2_dec_01b): one interned enum type whose
    // single member is 64 KiB, referenced by 2000 `SchemaField` nodes. The
    // member string is directly referenced exactly once in the whole image
    // (one aux entry of one interned type), so a per-string budget would
    // charge 64 KiB — while decode clones it 2000 times (131 MB). The
    // 1 MiB budget sits between those two numbers: it trips only if the
    // type fan-out is charged per referencing node.
    const N: usize = 2000;
    const BIG_LEN: usize = 64 * 1024;
    let big = "x".repeat(BIG_LEN);
    let mut module = InfinityModule::new();
    let mut fields: Vec<(String, active_infinity::NodeId)> = Vec::with_capacity(N);
    for i in 0..N {
        let id = module.push(Inode::SchemaField(SchemaFieldSpec::bare(TypeSpec::Enum(
            vec![big.clone(), "b".to_string()],
        ))));
        fields.push((format!("f{i:04}"), id));
    }
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode schema-field module");
    let meta = validate(&image).expect("validate schema-field image");
    assert_eq!(meta.types, 1, "the enum type must be interned to one entry");
    assert!(image.len() < 400_000, "image stays small: {}", image.len());
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 131 MB of per-field enum clones"),
    );
}

#[test]
fn r2_dec01_type_enum_allowed_when_budget_raised() {
    const N: usize = 2000;
    const BIG_LEN: usize = 64 * 1024;
    let big = "x".repeat(BIG_LEN);
    let mut module = InfinityModule::new();
    let mut fields: Vec<(String, active_infinity::NodeId)> = Vec::with_capacity(N);
    for i in 0..N {
        let id = module.push(Inode::SchemaField(SchemaFieldSpec::bare(TypeSpec::Enum(
            vec![big.clone(), "b".to_string()],
        ))));
        fields.push((format!("f{i:04}"), id));
    }
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode schema-field module");
    let decoded = decode_with(&image, with_budget(256 << 20)).expect("raised budget decodes");
    let mut materialised: u64 = 0;
    for node in decoded.nodes() {
        if let Inode::SchemaField(spec) = node {
            if let TypeSpec::Enum(members) = &spec.typ {
                materialised += members.iter().map(|s| s.len() as u64).sum::<u64>();
            }
        }
    }
    assert_eq!(materialised, (N as u64) * (BIG_LEN as u64 + 1));
}

#[test]
fn inf01_blob_payload_charged_per_blob_node() {
    // One 64 KiB payload shared by 100 `Blob` nodes: 6,553,600 decoded
    // payload bytes (plus media types) from one heap entry.
    let payload = vec![0xABu8; 64 * 1024];
    // The encoder verifies the declared hash against the payload.
    let hash = *blake3::hash(&payload).as_bytes();
    let mut module = InfinityModule::new();
    let mut elems = Vec::new();
    for _ in 0..100u32 {
        elems.push(module.push(Inode::Blob {
            hash,
            size: payload.len() as u64,
            tainted: false,
            media_type: "application/octet-stream".to_string(),
            payload: Some(payload.clone()),
        }));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode shared-blob module");
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 6.5 MB of blob payloads"),
    );
    assert!(decode(&image).is_ok());
}

#[test]
fn inf01_unit_name_charged_per_quantity_node() {
    // One 32 KiB named unit shared by 1000 `Quantity` nodes: 32,768,000
    // decoded name bytes (round-1 text: "a 64 KiB unit name x 100k
    // Quantity nodes").
    let name = "u".repeat(32 * 1024);
    let mut module = InfinityModule::new();
    let mut elems = Vec::new();
    for i in 0..1000u32 {
        let v = module.push(Inode::Int(i as i64));
        elems.push(module.push(Inode::Quantity {
            value: v,
            unit: UnitTag::Named(name.clone()),
        }));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode shared-unit module");
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 32 MB of unit names"),
    );
    assert!(decode(&image).is_ok());
}

#[test]
fn inf01_table_field_name_charged_per_field() {
    // One 16 KiB field name shared by 500 one-field tables: 8,388,608
    // decoded name bytes.
    let name = "f".repeat(16 * 1024);
    let mut module = InfinityModule::new();
    let mut tables = Vec::new();
    for i in 0..500u32 {
        let v = module.push(Inode::Int(i as i64));
        tables.push(module.push(Inode::Table {
            fields: vec![(name.clone(), v)],
        }));
    }
    let root = module.push(Inode::Array { elements: tables });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode shared-field-name module");
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 8 MB of field names"),
    );
    assert!(decode(&image).is_ok());
}

#[test]
fn inf01_annotation_string_charged_per_annotation() {
    // One 16 KiB intent string on 500 nodes: 8,388,608 decoded bytes.
    let text = "a".repeat(16 * 1024);
    let mut module = InfinityModule::new();
    let mut ids = Vec::new();
    for _ in 0..500 {
        ids.push(module.push(Inode::Null));
    }
    for &id in &ids {
        module.annotate(id, active_infinity::AnnotationKind::Intent(text.clone()));
    }
    module.set_root(Some(ids[0]));
    let image = encode(&module).expect("encode shared-annotation module");
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 8 MB of annotation strings"),
    );
    assert!(decode(&image).is_ok());
}

#[test]
fn inf01_secret_payload_charged_per_secret_node() {
    // 100 distinct 64 KiB secrets: 6,553,600 decoded bytes. Secrets are
    // not shared between nodes (each node has its own table entry), so this
    // pins the per-node secret charge rather than fan-out.
    let mut module = InfinityModule::new();
    let mut elems = Vec::new();
    for i in 0..100u32 {
        let mut payload = vec![0u8; 64 * 1024];
        payload[0] = i as u8;
        elems.push(module.push(Inode::Secret(SecretBytes::new(payload))));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode secret module");
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 6.5 MB of secrets"),
    );
    assert!(decode(&image).is_ok());
}

#[test]
fn inf01_provenance_strings_charged_per_entry() {
    // 100 provenance entries sharing one 64 KiB `Text` value: 6,553,600
    // decoded bytes from one heap entry.
    let shared = "p".repeat(64 * 1024);
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    module.set_provenance(Some(Provenance {
        producer: Some("budget-test".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: (0..100)
            .map(|i| ProvEntry {
                key: format!("k{i:03}"),
                value: ProvValue::Text(shared.clone()),
            })
            .collect(),
    }));
    let image = encode(&module).expect("encode provenance module");
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 6.5 MB of provenance text"),
    );
    assert!(decode(&image).is_ok());
}

#[test]
fn inf01_small_shared_strings_still_decode() {
    // The budget must not refuse ordinary sharing: 100 x 1 KiB = 100 KiB
    // decoded, far under every profile including `Limits::strict()`.
    let shared = "s".repeat(1024);
    let mut module = InfinityModule::new();
    let mut elems = Vec::new();
    for _ in 0..100u32 {
        elems.push(module.push(Inode::Str(shared.clone())));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode small shared-string module");
    let strict = DecodeOpts {
        limits: Limits::strict(),
        verify_hash: true,
        verify_canonical: false,
    };
    assert!(decode(&image).is_ok());
    assert!(decode_with(&image, strict).is_ok());
}

#[test]
fn r2_dec03r1_annotations_with_enforces_decoded_budget() {
    // R2-INF-DEC-03 rework 1 (F1, HIGH): one 16 KiB intent string on 500
    // nodes is 8,192,000 decoded bytes. Before the fix
    // `decode_annotations_with` returned Ok with all 500 annotations under
    // a 1 MiB budget while `decode_with` refused; the budget now trips
    // before any annotation string is cloned.
    let text = "a".repeat(16 * 1024);
    let mut module = InfinityModule::new();
    let mut ids = Vec::new();
    for _ in 0..500 {
        ids.push(module.push(Inode::Null));
    }
    for &id in &ids {
        module.annotate(id, active_infinity::AnnotationKind::Intent(text.clone()));
    }
    module.set_root(Some(ids[0]));
    let image = encode(&module).expect("encode shared-annotation module");
    validate(&image).expect("the image is structurally valid");
    // Setup: full decode refuses under the 1 MiB budget (also pinned by
    // `inf01_annotation_string_charged_per_annotation`).
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 8,192,000 bytes of annotation strings"),
    );
    // The fix: the accessor refuses the same bytes under the same budget,
    // and the error names the decoded-bytes leg (not just any limit).
    let err = decode_annotations_with(&image, with_budget(1 << 20)).expect_err(
        "decode_annotations_with(1 MiB) must refuse 8,192,000 bytes of annotation strings",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // ... and the no-opts/default path still succeeds: 8,192,000 bytes is
    // far under the 256 MiB default budget.
    let anns = decode_annotations(&image).expect("default decode_annotations still succeeds");
    assert_eq!(anns.len(), 500);
}

#[test]
fn r2_dec03r1_provenance_with_enforces_decoded_budget() {
    // R2-INF-DEC-03 rework 1 (F2, MEDIUM): 100 provenance entries sharing
    // one 64 KiB `Text` value is 6,553,600 decoded bytes. Before the fix
    // `decode_provenance_with` returned Ok with all 100 entries under a
    // 1 MiB budget while `decode_with` refused; the budget now trips before
    // any provenance string is cloned.
    let shared = "p".repeat(64 * 1024);
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    module.set_provenance(Some(Provenance {
        producer: Some("budget-test".to_string()),
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: (0..100)
            .map(|i| ProvEntry {
                key: format!("k{i:03}"),
                value: ProvValue::Text(shared.clone()),
            })
            .collect(),
    }));
    let image = encode(&module).expect("encode provenance module");
    validate(&image).expect("the image is structurally valid");
    assert_limit(
        &decode_with(&image, with_budget(1 << 20))
            .expect_err("a 1 MiB budget must refuse 6,553,600 bytes of provenance text"),
    );
    let err = decode_provenance_with(&image, with_budget(1 << 20))
        .expect_err("decode_provenance_with(1 MiB) must refuse 6,553,600 bytes of provenance text");
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // ... and the no-opts/default path still succeeds.
    let prov = decode_provenance(&image)
        .expect("default decode_provenance still succeeds")
        .expect("provenance present");
    assert_eq!(prov.entries.len(), 100);
}

#[test]
fn r2_dec03r1_annotations_with_refuses_zero_payload_flood() {
    // R2-INF-DEC-03 rework 2 (F1, HIGH): 25,000 Null children under an array
    // root, each annotated AiImmutable(false) + AiImmutable(true) = 50,000
    // annotations carrying zero string bytes. Before the fix
    // `check_decoded_budget` charged only annotation string lengths, so the
    // pre-pass charged 0 and `decode_annotations_with` returned Ok with
    // 50,000 Annotation records (50,000 x size_of::<Annotation>() =
    // 2,000,000 bytes on this 64-bit host) under a 1 MiB budget. The fix
    // charges one Annotation struct per annotation, so the 1 MiB budget
    // refuses and the exact boundary pins the charge, derived from
    // size_of (row 1391), not hard-coded.
    //
    // RE-PIN (CAND-R2-INF-DEC-03-R3-F2-CHILDREN, HIGH): the Array root's
    // 25,000 children are now charged too, one `NodeId` (4 bytes) each, so
    // the fixture total is 50,000 x size_of::<Annotation>() + 25,000 x
    // size_of::<NodeId>() = 2,100,000 bytes on this 64-bit host (1,100,000
    // on 32-bit, wasm32-wasip1 probe, probe1391). The old boundary
    // (2,000,000 admitted, 1,999,999 refused) is superseded: the new
    // boundary is the derived charge admitted, charge - 1 refused, and the
    // arithmetic is exact -- the charge trips only when the total EXCEEDS
    // the budget, and the fixture charges nothing else (Null nodes cost 0;
    // no bindings, no provenance, no extensions). Honest note on meaning:
    // this pin no longer isolates the
    // annotation charge -- it pins the SUM of the annotation charge and
    // the Array-children charge. The annotation charge in isolation is
    // pinned jointly with the children charge, which has its own exact
    // boundary pin in `r2_dec03r2_array_children_refuse_null_flood`
    // (2,097,152 x 4 = 8,388,608); the two pins together determine both
    // charges exactly, and neither pin alone does.
    let mut module = InfinityModule::new();
    let mut elems = Vec::with_capacity(25_000);
    let mut ids = Vec::with_capacity(25_000);
    for _ in 0..25_000 {
        let id = module.push(Inode::Null);
        ids.push(id);
        elems.push(id);
    }
    for &id in &ids {
        module.annotate(id, active_infinity::AnnotationKind::AiImmutable(false));
        module.annotate(id, active_infinity::AnnotationKind::AiImmutable(true));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode annotation flood module");
    assert!(
        image.len() < 2_500_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // The boundary value is derived from size_of, not hard-coded (row
    // 1391): 50,000 x size_of::<Annotation>() + 25,000 x
    // size_of::<NodeId>() -- 2,100,000 on this 64-bit host, 1,100,000 on
    // 32-bit (wasm32-wasip1 probe, probe1391: Annotation 20, NodeId 4).
    // A hard-coded 2,100,000 would pin the wrong boundary there (the
    // library charge uses the identical size_of expressions, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target). The 1 MiB legs below refuse on every target:
    // the derived charge exceeds 1 MiB on 32-bit too (1,100,000).
    let charge = 50_000u64 * std::mem::size_of::<Annotation>() as u64
        + 25_000u64 * std::mem::size_of::<NodeId>() as u64;
    // Setup: the full decode refuses under the same budget (the charge lives
    // in the shared pre-pass, so both paths agree).
    let err = assert_refuses(
        decode_with(&image, with_budget(1 << 20)),
        &format!(
            "a 1 MiB budget must refuse {charge} bytes of Annotation structs + Array children"
        ),
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // The fix: the accessor refuses the same structs under the same budget.
    let err = assert_refuses(
        decode_annotations_with(&image, with_budget(1 << 20)),
        &format!("decode_annotations_with(1 MiB) must refuse {charge} bytes of Annotation structs + Array children"),
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Boundary pin: exactly the derived charge decodes (the charge trips
    // only when the total EXCEEDS the budget), one byte less refuses. The
    // fixture charges nothing else: Null nodes cost 0, there are no
    // bindings, no provenance and no extensions.
    let admit_msg = format!(
        "a {charge}-byte budget must admit exactly 50,000 x {} + 25,000 x {} bytes",
        std::mem::size_of::<Annotation>(),
        std::mem::size_of::<NodeId>()
    );
    let anns = decode_annotations_with(&image, with_budget(charge)).expect(&admit_msg);
    assert_eq!(anns.len(), 50_000);
    assert_limit(&assert_refuses(
        decode_annotations_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Annotation structs + Array children",
            charge - 1
        ),
    ));
    // ... and the no-opts/default path still succeeds: the derived charge
    // is far under the 256 MiB default budget.
    let anns = decode_annotations(&image).expect("default decode_annotations still succeeds");
    assert_eq!(anns.len(), 50_000);
}

#[test]
fn r2_dec03r1_provenance_with_refuses_zero_text_flood() {
    // R2-INF-DEC-03 rework 2 (F1, HIGH, provenance analogue): 65,536
    // ProvValue::Flag entries with short unique keys. Before the fix
    // `check_decoded_budget` charged only provenance string bytes (the keys,
    // 6 bytes each = 393,216 bytes), so the pre-pass admitted the image
    // under a 1 MiB budget and `decode_provenance_with` returned Ok with
    // 65,536 ProvEntry records (65,536 x size_of::<ProvEntry>() =
    // 4,194,304 bytes on this 64-bit host). The fix charges one ProvEntry
    // struct per entry, so the total charge is the key bytes (393,216) +
    // 65,536 x size_of::<ProvEntry>() = 4,587,520 bytes on this 64-bit
    // host (4,063,232 on 32-bit, wasm32-wasip1 probe, probe1391) and the
    // 1 MiB budget refuses; the exact boundary pins the charge, derived
    // from size_of (row 1391), not hard-coded.
    //
    // NOTE on the profile: the wire provenance block is 96 + 65536*16 =
    // 1,048,672 bytes, over the default max_prov_bytes (64 KiB), so the
    // literal with_budget(1MiB) profile is refused at Validated::new by the
    // section-size leg (validate.rs ~2930, kind "provenance") -- the WRONG
    // leg. The decoded-budget leg is only discriminating once the block is
    // admissible, so this test raises max_prov_bytes to 2 MiB and keeps
    // max_decoded_bytes at 1 MiB.
    let opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            max_prov_bytes: 2 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    let entries: Vec<ProvEntry> = (0..65_536)
        .map(|i| ProvEntry {
            key: format!("k{i:05}"),
            value: ProvValue::Flag(i % 2 == 0),
        })
        .collect();
    // The boundary value is derived from size_of, not hard-coded (row
    // 1391): the key charge is the sum of the actual key lengths (the
    // library charges `provenance_string_bytes()`; each key is `k` + 5
    // digits, 6 bytes, so the sum is 393,216 on every target -- a fixture
    // property, not a target width), and the struct charge is 65,536 x
    // size_of::<ProvEntry>() -- the total is 4,587,520 on this 64-bit
    // host, 4,063,232 on 32-bit (wasm32-wasip1 probe, probe1391: ProvEntry
    // 56). A hard-coded 4,587,520 would pin the wrong boundary there (the
    // library charge uses the identical size_of expression, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target). The 1 MiB legs below refuse on every target:
    // the derived charge exceeds 1 MiB on 32-bit too (4,063,232).
    let key_bytes: u64 = entries.iter().map(|e| e.key.len() as u64).sum();
    let charge = key_bytes + 65_536u64 * std::mem::size_of::<ProvEntry>() as u64;
    module.set_provenance(Some(Provenance {
        producer: None,
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries,
    }));
    // R2-INF-ENC-02: encode enforces the provenance ceiling too, so the
    // flood module is built with the same raised max_prov_bytes the decode
    // profile below uses (2 MiB). The decoded-budget leg under test is
    // unchanged, and the bytes are identical to a default encode.
    let image = encode_with_limits(
        &module,
        Limits {
            max_prov_bytes: 2 << 20,
            ..Limits::default()
        },
    )
    .expect("encode provenance flood module");
    assert!(
        image.len() < 2_500_000,
        "image must stay small: {}",
        image.len()
    );
    validate_with(&image, opts)
        .expect("the image is structurally valid under raised max_prov_bytes");
    // Setup: the full decode refuses under the same budget.
    let err = assert_refuses(
        decode_with(&image, opts),
        &format!(
            "a 1 MiB budget must refuse {charge} bytes of provenance keys + ProvEntry structs"
        ),
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // The fix: the accessor refuses the same structs under the same budget.
    let err = assert_refuses(
        decode_provenance_with(&image, opts),
        &format!(
            "decode_provenance_with(1 MiB) must refuse {charge} bytes of provenance keys + ProvEntry structs"
        ),
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Boundary pin: exactly the derived charge decodes (the charge trips
    // only when the total EXCEEDS the budget), one byte less refuses. The
    // fixture charges nothing else: one Null node costs 0, there are no
    // bindings and no extensions.
    let ok_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: charge,
            max_prov_bytes: 2 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    let admit_msg = format!(
        "a {charge}-byte budget must admit exactly {key_bytes} key bytes + 65,536 x {} ProvEntry structs",
        std::mem::size_of::<ProvEntry>()
    );
    let prov = decode_provenance_with(&image, ok_opts)
        .expect(&admit_msg)
        .expect("provenance present");
    assert_eq!(prov.entries.len(), 65_536);
    let low_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: charge - 1,
            max_prov_bytes: 2 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    assert_limit(&assert_refuses(
        decode_provenance_with(&image, low_opts),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of provenance keys + ProvEntry structs",
            charge - 1
        ),
    ));
}

#[test]
fn r2_dec03r2_extensions_refuses_zero_payload_flood() {
    // R2-INF-DEC-03 rework 2 review finding F1 (HIGH), filed as
    // CAND-R2-INF-DEC-03-R3-F1: 65,536 extensions with empty payloads.
    // Before the fix `check_decoded_budget` charged only the payload
    // lengths, so the pre-pass charged 0 and `decode_with` returned Ok
    // while materialising a Vec<(u64, Vec<u8>)> of 65,536 tuples
    // (65,536 x size_of::<(u64, Vec<u8>)>() bytes, 2,097,152 on 64-bit
    // targets) under a 1 MiB budget. The fix charges one tuple per
    // extension, so the 1 MiB budget refuses and the exact boundary pins
    // the charge: 65,536 x size_of::<(u64, Vec<u8>)>().
    //
    // NOTE on the profile: the extension count leg (`validate_counts`,
    // `count > max_extensions`, default 65,536) admits exactly 65,536
    // entries, and there is no section-byte cap for extensions (unlike
    // `max_prov_bytes`), so the plain 1 MiB profile reaches the
    // decoded-budget leg directly -- no limit has to be raised. The
    // fixture charges nothing else: one Null root costs 0, there are no
    // bindings, no annotations and no provenance.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    for tag in 0..65_536u64 {
        module.add_extension(tag, Vec::new());
    }
    let image = encode(&module).expect("encode extension flood module");
    assert!(
        image.len() < 2_500_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // The boundary value is computed from the tuple size, not hard-coded:
    // size_of::<(u64, Vec<u8>)>() is 32 on 64-bit targets but 24 on
    // 32-bit/wasm targets (Vec is 12 bytes there, and the tuple's
    // alignment of 8 rounds 8 + 12 = 20 up to 24 - measured on wasm32,
    // see the fix record), so a hard-coded 2,097,152 would pin the wrong
    // boundary there. On this 64-bit host the computed value is still
    // exactly 2,097,152.
    let tuple_bytes = 65_536u64 * std::mem::size_of::<(u64, Vec<u8>)>() as u64;
    // Setup: the full decode refuses under the same budget (the charge
    // lives in the shared pre-pass, so both paths agree).
    let err = assert_refuses(
        decode_with(&image, with_budget(1 << 20)),
        "a 1 MiB budget must refuse 65,536 extension tuples",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // The canonical proof path allocates it too (validate.rs:171 runs
    // decode_validated): the default path, which proves canonicality,
    // refuses under the same budget.
    let canonical_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    let err = assert_refuses(
        decode_with(&image, canonical_opts),
        "a 1 MiB budget with verify_canonical must refuse 65,536 extension tuples",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Boundary pin: exactly 65,536 extension tuples decodes (the charge
    // trips only when the total EXCEEDS the budget), one byte less
    // refuses. The budget is the computed `tuple_bytes` above, so the
    // pin tracks the tuple size on every target.
    let decoded = decode_with(&image, with_budget(tuple_bytes))
        .expect("a boundary budget must admit exactly 65,536 extension tuples");
    assert_eq!(decoded.extensions().len(), 65_536);
    assert!(
        decoded.extensions().iter().all(|(_, p)| p.is_empty()),
        "every extension payload must be empty"
    );
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(tuple_bytes - 1)),
        "a one-byte-shorter budget must refuse 65,536 extension tuples",
    ));
    // ... and the no-opts/default path still succeeds: the tuple charge is
    // far under the 256 MiB default budget.
    let decoded = decode(&image).expect("default decode still succeeds");
    assert_eq!(decoded.extensions().len(), 65_536);
}

#[test]
fn r2_dec03r3_f1r1_l5_accessors_refuse_extension_flood() {
    // CAND-R2-INF-DEC-03-R3-F1-R1-L5 (LOW, review of the 1027 fix,
    // finding F5, behavior note): the metadata-only accessors run the
    // shared `check_decoded_budget` pre-pass, so they refuse a valid image
    // with 65,536 empty extensions under a 1 MiB budget even though they
    // never materialise the extension tuples. This is fail-closed by
    // design, and the sibling test's "both paths agree" setup already
    // treats it as intended -- but no test pinned the ACCESSOR side, and
    // the accessor docs still said only "(cheap metadata read)" plus "the
    // decoded-bytes budget is enforced here too", which a reader could
    // take to mean only the materialised class is charged. The accessor
    // docs now state the shared-pre-pass semantics; this test pins the
    // intended refusal (and the boundary admit) for both accessors on the
    // same fixture the sibling test uses: one Null root, 65,536 empty
    // extensions, nothing else charged.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    for tag in 0..65_536u64 {
        module.add_extension(tag, Vec::new());
    }
    let image = encode(&module).expect("encode extension flood module");
    validate(&image).expect("the image is structurally valid");
    // The boundary value is computed from the tuple size, not hard-coded
    // (L4): size_of::<(u64, Vec<u8>)>() is 32 on 64-bit targets but 24 on
    // 32-bit/wasm targets, so a hard-coded 2,097,152 would pin the wrong
    // boundary there. On this 64-bit host the computed value is still
    // exactly 2,097,152.
    let tuple_bytes = 65_536u64 * std::mem::size_of::<(u64, Vec<u8>)>() as u64;
    // The intended refusal: both accessors refuse under a 1 MiB budget,
    // on the decoded-bytes limit, even though neither materialises an
    // extension tuple.
    let err = assert_refuses(
        decode_annotations_with(&image, with_budget(1 << 20)),
        "decode_annotations_with(1 MiB) must refuse 65,536 extension tuples it never materialises",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    let err = assert_refuses(
        decode_provenance_with(&image, with_budget(1 << 20)),
        "decode_provenance_with(1 MiB) must refuse 65,536 extension tuples it never materialises",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Boundary pin: exactly 65,536 extension tuples admits (the charge
    // trips only when the total EXCEEDS the budget), one byte less
    // refuses. The fixture charges nothing else: the accessors return an
    // empty annotation list and no provenance.
    let anns = decode_annotations_with(&image, with_budget(tuple_bytes))
        .expect("a boundary budget must admit exactly 65,536 extension tuples");
    assert_eq!(anns.len(), 0);
    let prov = decode_provenance_with(&image, with_budget(tuple_bytes))
        .expect("a boundary budget must admit exactly 65,536 extension tuples");
    assert!(prov.is_none());
    assert_limit(&assert_refuses(
        decode_annotations_with(&image, with_budget(tuple_bytes - 1)),
        "a one-byte-shorter budget must refuse 65,536 extension tuples",
    ));
    assert_limit(&assert_refuses(
        decode_provenance_with(&image, with_budget(tuple_bytes - 1)),
        "a one-byte-shorter budget must refuse 65,536 extension tuples",
    ));
}

#[test]
fn r2_dec03r3_f3r1_l4_accessors_refuse_binding_flood() {
    // CAND-R2-INF-DEC-03-R3-F3-R1-L4 (LOW, review of the 1029 fix,
    // finding L4, behavior note): the metadata-only accessors run the
    // shared `check_decoded_budget` pre-pass, so they refuse a valid image
    // with 209,715 bindings under a 1 MiB budget even though they never
    // materialise a binding tuple. This is fail-closed by design, and the
    // sibling test's "both paths agree" setup already treats it as
    // intended -- but no test pinned the ACCESSOR side, and the accessor
    // docs still named only the extension tuples, which a reader could
    // take to mean only that class is charged. The accessor docs now state
    // the binding charge too; this test pins the intended refusal (and the
    // boundary admit) for both accessors on the same fixture the sibling
    // test uses: 209,715 bindings with unique 5-char names, one Null root,
    // nothing else charged.
    let image = bindings_flood_image(209_715, 5);
    assert!(
        image.len() < 5_000_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // The boundary value is computed from the tuple sizes, not hard-coded
    // (L1): per binding the charge is `width` (name) +
    // size_of::<(&str, NodeId)>() + size_of::<(String, NodeId)>(), which is
    // 5 + 24 + 32 = 61 bytes on this 64-bit host, so the total is exactly
    // 209,715 x 61 = 12,792,615. On i686 the tuples are 12 + 16 = 28 bytes,
    // so the same fixture charges 209,715 x 33 = 6,920,595 bytes and a
    // hard-coded 12,792,615 would pin the wrong boundary there (the
    // library charge uses the identical size_of expressions, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target). A boundary budget admits exactly that (the
    // charge trips only when the total EXCEEDS it); one byte less refuses.
    let width = 5usize;
    let count = 209_715u64;
    let per_binding = width as u64
        + std::mem::size_of::<(&str, NodeId)>() as u64
        + std::mem::size_of::<(String, NodeId)>() as u64;
    let boundary = count * per_binding;
    // The intended refusal: both accessors refuse under a 1 MiB budget,
    // on the decoded-bytes limit, even though neither materialises a
    // binding tuple.
    let err = assert_refuses(
        decode_annotations_with(&image, with_budget(1 << 20)),
        "decode_annotations_with(1 MiB) must refuse 209,715 bindings it never materialises",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    let err = assert_refuses(
        decode_provenance_with(&image, with_budget(1 << 20)),
        "decode_provenance_with(1 MiB) must refuse 209,715 bindings it never materialises",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Boundary pin: exactly 209,715 bindings admit (the charge trips only
    // when the total EXCEEDS the budget), one byte less refuses. The
    // fixture charges nothing else: the accessors return an empty
    // annotation list and no provenance.
    let anns = decode_annotations_with(&image, with_budget(boundary))
        .expect("a boundary budget must admit exactly 209,715 bindings");
    assert_eq!(anns.len(), 0);
    let prov = decode_provenance_with(&image, with_budget(boundary))
        .expect("a boundary budget must admit exactly 209,715 bindings");
    assert!(prov.is_none());
    assert_limit(&assert_refuses(
        decode_annotations_with(&image, with_budget(boundary - 1)),
        "a one-byte-shorter budget must refuse 209,715 bindings",
    ));
    assert_limit(&assert_refuses(
        decode_provenance_with(&image, with_budget(boundary - 1)),
        "a one-byte-shorter budget must refuse 209,715 bindings",
    ));
}

/// `tables` Table (or SchemaTable, when `schema`) nodes, each with the same
/// `names` as field names, all pointing at one Null, under an Array root.
fn table_field_flood_image(tables: u32, names: &[&str], schema: bool) -> Vec<u8> {
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let mut elems = Vec::with_capacity(tables as usize);
    for _ in 0..tables {
        let fields: Vec<_> = names.iter().map(|name| (name.to_string(), null)).collect();
        let node = if schema {
            Inode::SchemaTable {
                fields,
                closed: false,
            }
        } else {
            Inode::Table { fields }
        };
        elems.push(module.push(node));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    encode(&module).expect("encode table field flood module")
}

/// (tables, table fields, schema tables, schema fields) in a decoded module.
fn count_table_fields(module: &InfinityModule) -> (usize, usize, usize, usize) {
    let mut tables = 0usize;
    let mut table_fields = 0usize;
    let mut schema_tables = 0usize;
    let mut schema_fields = 0usize;
    for node in module.nodes() {
        match node {
            Inode::Table { fields } => {
                tables += 1;
                table_fields += fields.len();
            }
            Inode::SchemaTable { fields, .. } => {
                schema_tables += 1;
                schema_fields += fields.len();
            }
            _ => {}
        }
    }
    (tables, table_fields, schema_tables, schema_fields)
}

#[test]
fn r2_dec03r2_table_fields_refuse_zero_name_flood() {
    // R2-INF-DEC-03 rework 2 review finding F2 (HIGH), filed as
    // CAND-R2-INF-DEC-03-R3-F2: 262,144 Table nodes x 4 one-letter fields
    // ('a'..'d'), all pointing at one Null, under an Array root. Before the
    // fix `check_decoded_budget` charged only the field-name lengths, so the
    // pre-pass charged 1,048,576 bytes -- exactly the 1 MiB budget, which
    // trips only when the total EXCEEDS it -- and `decode_with` returned Ok
    // while materialising 1,048,576 x size_of::<(String, NodeId)>() =
    // 33,554,432 bytes of field Vecs on this 64-bit host. The fix charges
    // one (String, NodeId) tuple per field, so the total charge is
    // 1,048,576 + 33,554,432 = 34,603,008 bytes on this 64-bit host
    // (18,874,368 on 32-bit, wasm32-wasip1 probe, probe1391) and the 1 MiB
    // budget refuses; the exact boundary pins the charge, derived from
    // size_of (row 1391), not hard-coded, with empty-name
    // fields, one per table (four empty names in one table are
    // DuplicateField, encode-side and validate.rs:1601).
    //
    // RE-PIN (CAND-R2-INF-DEC-03-R3-F2-CHILDREN, HIGH): the Array root's
    // 262,144 children are now charged too, one `NodeId` (4 bytes) each,
    // so the flood total is 34,603,008 + 1,048,576 = 35,651,584 bytes on
    // this 64-bit host (18,874,368 on 32-bit) and the boundary total is
    // 32,768 x size_of::<(String, NodeId)>() + 32,768 x
    // size_of::<NodeId>() = 1,179,648 bytes on this 64-bit host (655,360
    // on 32-bit, probe1391). The old boundary (1,048,576 admitted,
    // 1,048,575 refused) is superseded.
    // Honest note on meaning, as in the annotation flood test: this pin
    // now pins the SUM of the field-tuple charge and the Array-children
    // charge, not the field charge in isolation; the field charge in
    // isolation is pinned jointly with the children charge, which has
    // its own exact boundary pin in
    // `r2_dec03r2_array_children_refuse_null_flood` (2,097,152 x 4 =
    // 8,388,608); the two pins together determine both charges exactly.
    //
    // NOTE on the profile: the node count leg (max_nodes 1<<22) and the
    // field count leg (max_fields 1<<24) both admit the fixture, so the
    // plain 1 MiB profile reaches the decoded-budget leg directly -- no
    // limit has to be raised. The fixture charges nothing else: one Null
    // costs 0, the Array root (kind 7) charges one `NodeId` (4 bytes) per
    // child -- see CAND-R2-INF-DEC-03-R3-F2-CHILDREN -- there are no
    // bindings, no annotations, no provenance and no extensions.
    let image = table_field_flood_image(262_144, &["a", "b", "c", "d"], false);
    assert!(
        image.len() < 35_000_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // The boundary value is derived from size_of, not hard-coded (row
    // 1391): 32,768 x size_of::<(String, NodeId)>() + 32,768 x
    // size_of::<NodeId>() -- 1,179,648 on this 64-bit host, 655,360 on
    // 32-bit (wasm32-wasip1 probe, probe1391: (String, NodeId) 16,
    // NodeId 4). A hard-coded 1,179,648 would pin the wrong boundary
    // there (the library charge uses the identical size_of expressions,
    // in src/decode.rs `check_decoded_budget`, so the derived boundary
    // tracks it on every target).
    let charge = 32_768u64 * std::mem::size_of::<(String, NodeId)>() as u64
        + 32_768u64 * std::mem::size_of::<NodeId>() as u64;
    // The flood total is derived the same way: 1,048,576 fields x
    // size_of::<(String, NodeId)>() + 1,048,576 name bytes (one per
    // field, 'a'..'d') + 262,144 x size_of::<NodeId>() Array children --
    // 35,651,584 on this 64-bit host, 18,874,368 on 32-bit (probe1391).
    // The 1 MiB legs below refuse on every target: the flood charge
    // exceeds 1 MiB on 32-bit too (18,874,368).
    let flood_charge = 1_048_576u64 * std::mem::size_of::<(String, NodeId)>() as u64
        + 1_048_576u64
        + 262_144u64 * std::mem::size_of::<NodeId>() as u64;
    // Setup: the full decode refuses under the same budget (the charge lives
    // in the shared pre-pass, so both paths agree).
    let err = assert_refuses(
        decode_with(&image, with_budget(1 << 20)),
        &format!(
            "a 1 MiB budget must refuse {flood_charge} bytes of field tuples + Array children"
        ),
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // The canonical proof path allocates it too (validate.rs:171 runs
    // decode_validated): the default path, which proves canonicality,
    // refuses under the same budget.
    let canonical_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    let err = assert_refuses(
        decode_with(&image, canonical_opts),
        &format!(
            "a 1 MiB budget with verify_canonical must refuse {flood_charge} bytes of field tuples + Array children"
        ),
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Boundary pin with empty-name fields, one per table: 32,768 tables x
    // 1 empty field x size_of::<(String, NodeId)>() = 1,048,576 bytes on
    // this 64-bit host, plus 32,768 Array children x size_of::<NodeId>()
    // = 131,072 bytes, for the derived total of 1,179,648 bytes that
    // decodes (the charge trips only when the total EXCEEDS the budget),
    // one byte less refuses.
    let boundary = table_field_flood_image(32_768, &[""], false);
    assert!(
        boundary.len() < 10_000_000,
        "boundary image must stay small: {}",
        boundary.len()
    );
    validate(&boundary).expect("the boundary image is structurally valid");
    let admit_msg = format!(
        "a {charge}-byte budget must admit exactly 32,768 x {} + 32,768 x {} bytes",
        std::mem::size_of::<(String, NodeId)>(),
        std::mem::size_of::<NodeId>()
    );
    let decoded = decode_with(&boundary, with_budget(charge)).expect(&admit_msg);
    let (tables, fields, _, _) = count_table_fields(&decoded);
    assert_eq!(tables, 32_768);
    assert_eq!(fields, 32_768);
    let all_empty = decoded.nodes().iter().all(|node| match node {
        Inode::Table { fields } => fields.iter().all(|(name, _)| name.is_empty()),
        _ => true,
    });
    assert!(all_empty, "every boundary field name must be empty");
    assert_limit(&assert_refuses(
        decode_with(&boundary, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of field tuples + Array children",
            charge - 1
        ),
    ));
    // ... and the no-opts/default path still succeeds: the flood charge
    // is far under the 256 MiB default budget.
    let decoded = decode(&image).expect("default decode still succeeds");
    let (tables, fields, _, _) = count_table_fields(&decoded);
    assert_eq!(tables, 262_144);
    assert_eq!(fields, 1_048_576);
}

#[test]
fn r2_dec03r2_schema_table_fields_charged_like_table() {
    // The same loop (kind 8 | 20) charges SchemaTable fields: 8,192
    // SchemaTable nodes x 1 empty field each = 8,192 x
    // size_of::<(String, NodeId)>() = 262,144 bytes on this 64-bit host.
    // The derived-charge budget admits exactly that (the charge trips
    // only when the total EXCEEDS it); one byte less refuses; the 1 MiB
    // budget admits it too, and the default path still succeeds.
    //
    // RE-PIN (CAND-R2-INF-DEC-03-R3-F2-CHILDREN, HIGH): the Array root's
    // 8,192 children are now charged too, one `NodeId` (4 bytes) each, so
    // the total is 8,192 x size_of::<(String, NodeId)>() + 8,192 x
    // size_of::<NodeId>() = 294,912 bytes on this 64-bit host (163,840
    // on 32-bit, wasm32-wasip1 probe, probe1391). The old boundary
    // (262,144 admitted, 262,143 refused) is superseded; the new boundary
    // is the derived charge admitted, charge - 1 refused, derived from
    // size_of (row 1391), not hard-coded. As in the annotation flood
    // test, this pin now pins the SUM of the field-tuple charge and the
    // Array-children charge; the two charges are determined exactly only
    // jointly with `r2_dec03r2_array_children_refuse_null_flood`.
    let image = table_field_flood_image(8_192, &[""], true);
    assert!(
        image.len() < 5_000_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // The boundary value is derived from size_of, not hard-coded (row
    // 1391): 8,192 x size_of::<(String, NodeId)>() + 8,192 x
    // size_of::<NodeId>() -- 294,912 on this 64-bit host, 163,840 on
    // 32-bit (wasm32-wasip1 probe, probe1391: (String, NodeId) 16, NodeId
    // 4). A hard-coded 294,912 would pin the wrong boundary there (the
    // library charge uses the identical size_of expressions, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target). The 1 MiB leg below admits on every target:
    // the derived charge fits the 1 MiB budget on 32-bit too (163,840).
    let charge = 8_192u64 * std::mem::size_of::<(String, NodeId)>() as u64
        + 8_192u64 * std::mem::size_of::<NodeId>() as u64;
    let admit_msg = format!(
        "a {charge}-byte budget must admit exactly 8,192 x {} + 8,192 x {} bytes",
        std::mem::size_of::<(String, NodeId)>(),
        std::mem::size_of::<NodeId>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_msg);
    let (_, _, schema_tables, schema_fields) = count_table_fields(&decoded);
    assert_eq!(schema_tables, 8_192);
    assert_eq!(schema_fields, 8_192);
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of schema-table field tuples + Array children",
            charge - 1
        ),
    ));
    let admit_1mib_msg = format!(
        "a 1 MiB budget must admit {charge} bytes of schema-table field tuples + Array children"
    );
    let decoded = decode_with(&image, with_budget(1 << 20)).expect(&admit_1mib_msg);
    let (_, _, schema_tables, schema_fields) = count_table_fields(&decoded);
    assert_eq!(schema_tables, 8_192);
    assert_eq!(schema_fields, 8_192);
    let decoded = decode(&image).expect("default decode still succeeds");
    let (_, _, schema_tables, schema_fields) = count_table_fields(&decoded);
    assert_eq!(schema_tables, 8_192);
    assert_eq!(schema_fields, 8_192);
}

/// `count` bindings, each a zero-padded hex name of `width` chars, all
/// pointing at the one Null node, under that node as root. Built with
/// `from_parts` (not `bind`, which scans the vec per call -- O(n^2) for
/// 209,715 bindings). Names ascend with `i`, so they are already sorted
/// as the validator requires (strictly increasing, `check_bindings`).
fn bindings_flood_image(count: u32, width: usize) -> Vec<u8> {
    let bindings: Vec<(String, NodeId)> = (0..count)
        .map(|i| (format!("{:0width$x}", i, width = width), NodeId(0)))
        .collect();
    let module = InfinityModule::from_parts(
        vec![Inode::Null],
        Some(NodeId(0)),
        bindings,
        Vec::new(),
        None,
    );
    encode(&module).expect("encode bindings flood module")
}

#[test]
fn r2_dec03r2_bindings_refuse_name_flood() {
    // R2-INF-DEC-03 rework 2 review finding F3 (MEDIUM), filed as
    // CAND-R2-INF-DEC-03-R3-F3: ~209,715 unique 5-char binding names.
    // Before the fix `check_decoded_budget` charged only the name
    // lengths, so the pre-pass charged 209,715 x 5 = 1,048,575 bytes --
    // just under the 1 MiB budget, which trips only when the total
    // EXCEEDS it -- and `decode_with` returned Ok while materialising
    // 209,715 x (size_of::<(&str, NodeId)>() + size_of::<(String,
    // NodeId)>()) bytes of tuples: one `(&str, NodeId)` per binding from
    // `Validated::bindings()` and one `(String, NodeId)` per binding from
    // `decode_validated`. On a 64-bit host that is 209,715 x (24 + 32) =
    // 11,744,040 bytes of tuples, so the total charge is 1,048,575 +
    // 11,744,040 = 12,792,615 bytes and the 1 MiB budget refuses; the
    // exact boundary pins the charge in the companion test below.
    //
    // NOTE on the profile: the binding count leg (`max_bindings`
    // 1<<20) and the string legs (`max_strings` 1<<22,
    // `max_string_bytes` 64 MiB) all admit the fixture, so the plain
    // 1 MiB profile reaches the decoded-budget leg directly -- no limit
    // has to be raised. The fixture charges nothing else: one Null root
    // costs 0, there are no annotations, no provenance and no extensions.
    let image = bindings_flood_image(209_715, 5);
    assert!(
        image.len() < 5_000_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // Setup: the full decode refuses under the same budget (the charge
    // lives in the shared pre-pass, so both paths agree).
    let err = assert_refuses(
        decode_with(&image, with_budget(1 << 20)),
        "a 1 MiB budget must refuse 209,715 bindings of names + tuples",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // The canonical proof path allocates it too (validate.rs:171 runs
    // decode_validated): the default path, which proves canonicality,
    // refuses under the same budget.
    let canonical_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    let err = assert_refuses(
        decode_with(&image, canonical_opts),
        "a 1 MiB budget with verify_canonical must refuse 209,715 bindings of names + tuples",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // ... and the no-opts/default path still succeeds: the binding charge
    // is far under the 256 MiB default budget.
    let decoded = decode(&image).expect("default decode still succeeds");
    assert_eq!(decoded.bindings().len(), 209_715);
    assert_eq!(decoded.bindings().first().unwrap().0, "00000");
    assert_eq!(decoded.bindings().last().unwrap().0, "33332");
}

#[test]
fn r2_dec03r2_bindings_boundary_pins_tuple_charge() {
    // Boundary pin for the same fix: 16,384 bindings x 8-char names.
    // The boundary value is computed from the tuple sizes, not hard-coded
    // (L1): per binding the charge is `width` (name) +
    // size_of::<(&str, NodeId)>() + size_of::<(String, NodeId)>(), which is
    // 8 + 24 + 32 = 64 bytes on this 64-bit host, so the total is exactly
    // 16,384 x 64 = 1,048,576 = 1 MiB. On i686 the tuples are 12 + 16 =
    // 28 bytes, so the same fixture charges 16,384 x 36 = 589,824 bytes
    // and a hard-coded 1,048,576 would pin the wrong boundary there (the
    // library charge uses the identical size_of expressions, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target). A boundary budget admits exactly that (the
    // charge trips only when the total EXCEEDS it); one byte less refuses.
    // A names-only budget (16,384 x 8 = 131,072 bytes) -- which admitted
    // pre-fix -- refuses, pinning that the tuple charge is present at all;
    // the exact boundary admission pins its size on every target.
    let width = 8usize;
    let count = 16_384u64;
    let per_binding = width as u64
        + std::mem::size_of::<(&str, NodeId)>() as u64
        + std::mem::size_of::<(String, NodeId)>() as u64;
    let boundary = count * per_binding;
    let image = bindings_flood_image(count as u32, width);
    assert!(
        image.len() < 1_000_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    let decoded = decode_with(&image, with_budget(boundary)).expect(
        "a boundary budget must admit exactly 16,384 bindings at the derived per-binding charge",
    );
    assert_eq!(decoded.bindings().len(), 16_384);
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(boundary - 1)),
        "a one-byte-shorter budget must refuse 16,384 bindings at the derived per-binding charge",
    ));
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(count * (width as u64))),
        "a names-only budget must refuse 16,384 bindings at the derived per-binding charge",
    ));
    let decoded = decode(&image).expect("default decode still succeeds");
    assert_eq!(decoded.bindings().len(), 16_384);
}

/// `fields` SchemaField nodes, each naming one interned enum type with
/// `members` empty members, under an Array root. The encoder interns the
/// identical enum to one type entry (asserted by the test via meta.types).
fn type_enum_flood_image(fields: u32, members: usize) -> Vec<u8> {
    let members_vec = vec![String::new(); members];
    let mut module = InfinityModule::new();
    let mut elems = Vec::with_capacity(fields as usize);
    for _ in 0..fields {
        let id = module.push(Inode::SchemaField(SchemaFieldSpec::bare(TypeSpec::Enum(
            members_vec.clone(),
        ))));
        elems.push(id);
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    encode(&module).expect("encode type-enum module")
}

/// (schema fields, type-enum members) in a decoded module.
fn count_type_enum_slots(module: &InfinityModule) -> (usize, usize) {
    let mut fields = 0usize;
    let mut members = 0usize;
    for node in module.nodes() {
        if let Inode::SchemaField(spec) = node {
            fields += 1;
            if let TypeSpec::Enum(items) = &spec.typ {
                members += items.len();
            }
        }
    }
    (fields, members)
}

#[test]
fn r2_dec03r2f1_type_enum_slots_refuse_empty_member_flood() {
    // CAND-R2-INF-DEC-03-R3-F2-R1-F1 (CRITICAL, review of the 1028 fix,
    // finding 1): one interned enum type with 65,536 empty members,
    // referenced by one SchemaField. The member strings carry 0 payload
    // bytes, but decode clones one `String` (size_of::<String>(), 24 bytes
    // on this 64-bit host) per member per referencing node: 65,536 x
    // size_of::<String>() = 1,572,864 bytes on this 64-bit host (786,432
    // on 32-bit, wasm32-wasip1 probe, probe1391) under a 1 MiB budget.
    // Pre-fix `type_cost` summed only member text (0), so the image
    // decoded; post-fix the slot charge refuses it on 64-bit -- and on
    // 32-bit the derived charge (786,436) fits the 1 MiB budget, so the
    // 1 MiB legs below are charge-relative (row 1391).
    //
    // NOTE on the profile: the node count leg (max_nodes 1<<22) and the aux
    // count leg (max_aux 1<<24) both admit the fixture, so the plain 1 MiB
    // profile reaches the decoded-budget leg directly -- no limit has to be
    // raised. The fixture charges nothing else: the Array root (kind 7)
    // charges one `NodeId` (4 bytes) per child -- see
    // CAND-R2-INF-DEC-03-R3-F2-CHILDREN -- there are no bindings, no
    // annotations, no provenance and no extensions, and the SchemaField
    // carries no deprecated string.
    let image = type_enum_flood_image(1, 65_536);
    assert!(
        image.len() < 600_000,
        "image must stay small: {}",
        image.len()
    );
    let meta = validate(&image).expect("the image is structurally valid");
    assert_eq!(meta.types, 1, "the enum type must be interned to one entry");
    // The boundary value is derived from size_of, not hard-coded (row
    // 1391): 65,536 x size_of::<String>() + 1 x size_of::<NodeId>() (the
    // Array root's one child) -- 1,572,868 on this 64-bit host, 786,436
    // on 32-bit (wasm32-wasip1 probe, probe1391: String 12, NodeId 4). A
    // hard-coded 1,572,868 would pin the wrong boundary there (the
    // library charge uses the identical size_of expressions, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target).
    let charge =
        65_536u64 * std::mem::size_of::<String>() as u64 + std::mem::size_of::<NodeId>() as u64;
    // Flood refusal, lenient path: the derived charge under a 1 MiB
    // budget. The 1 MiB leg is charge-relative (row 1319 re-scope #2, as
    // in the encode mirror below): on targets where the derived charge
    // exceeds 1 MiB it refuses as before; where it fits (32-bit,
    // 786,436) the decode admits under the 1 MiB budget, and the leg
    // pins that admission with the derived charge.
    if charge > (1 << 20) {
        let err = assert_refuses(
            decode_with(&image, with_budget(1 << 20)),
            &format!(
                "a 1 MiB budget must refuse {charge} bytes of type-enum member Strings + Array child"
            ),
        );
        assert_limit(&err);
        assert!(
            err.to_string().contains("decoded bytes"),
            "the refusal must name the decoded-bytes budget, got {err}"
        );
    } else {
        let admit_1mib_msg = format!(
            "a 1 MiB budget must admit {charge} bytes of type-enum member Strings + Array child: the derived charge fits the 1 MiB budget, so the leg admits on this target"
        );
        let decoded = decode_with(&image, with_budget(1 << 20)).expect(&admit_1mib_msg);
        let (fields, members) = count_type_enum_slots(&decoded);
        assert_eq!(fields, 1);
        assert_eq!(members, 65_536);
    }
    // The canonical proof path allocates it too (validate.rs runs
    // decode_validated): the default path, which proves canonicality,
    // refuses under the same budget.
    let canonical_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    if charge > (1 << 20) {
        let err = assert_refuses(
            decode_with(&image, canonical_opts),
            &format!(
                "a 1 MiB budget with verify_canonical must refuse {charge} bytes of type-enum member Strings + Array child"
            ),
        );
        assert_limit(&err);
        assert!(
            err.to_string().contains("decoded bytes"),
            "the refusal must name the decoded-bytes budget, got {err}"
        );
    } else {
        let admit_1mib_msg = format!(
            "a 1 MiB budget with verify_canonical must admit {charge} bytes of type-enum member Strings + Array child: the derived charge fits the 1 MiB budget, so the leg admits on this target"
        );
        let decoded = decode_with(&image, canonical_opts).expect(&admit_1mib_msg);
        let (fields, members) = count_type_enum_slots(&decoded);
        assert_eq!(fields, 1);
        assert_eq!(members, 65_536);
    }
    // Exact boundary: 65,536 x size_of::<String>() + 1 x
    // size_of::<NodeId>() = 1,572,868 bytes on this 64-bit host -- the
    // single Array child of the one-field root (RE-PIN, see
    // CAND-R2-INF-DEC-03-R3-F2-CHILDREN; the old boundary was 1,572,864).
    // A budget of exactly the derived charge admits (the charge trips
    // only when the total EXCEEDS the budget); one byte less refuses. As
    // in the annotation flood test, this pin now pins the SUM of the
    // member-slot charge and the Array-children charge.
    let admit_msg = format!(
        "a {charge}-byte budget must admit exactly 65,536 x {} + 1 x {} bytes",
        std::mem::size_of::<String>(),
        std::mem::size_of::<NodeId>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_msg);
    let (fields, members) = count_type_enum_slots(&decoded);
    assert_eq!(fields, 1);
    assert_eq!(members, 65_536);
    let all_empty = decoded.nodes().iter().all(|node| match node {
        Inode::SchemaField(spec) => match &spec.typ {
            TypeSpec::Enum(items) => items.iter().all(|s| s.is_empty()),
            _ => true,
        },
        _ => true,
    });
    assert!(all_empty, "every boundary enum member must be empty");
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of type-enum member Strings + Array child",
            charge - 1
        ),
    ));
    // ... and the no-opts/default path still succeeds: the derived charge
    // is far under the 256 MiB default budget.
    let decoded = decode(&image).expect("default decode still succeeds");
    let (fields, members) = count_type_enum_slots(&decoded);
    assert_eq!(fields, 1);
    assert_eq!(members, 65_536);
}

#[test]
fn r2_dec03r2_provenance_projection_includes_producer_model_tool() {
    // R2-INF-DEC-03 rework 2 (F2, MEDIUM): one 64 MiB string, provenance
    // producer = model = tool = that string, zero entries. Before the fix
    // `check_provenance` projected only entry keys and Text values (0 here),
    // then `self.provenance()?` cloned 3 x 64 MiB = 192 MiB under a 1 MiB
    // max_working_bytes, and the accessor's decoded charge (192 MiB) still
    // fit the 256 MiB max_decoded_bytes, so `decode_provenance_with`
    // returned Ok with 192 MiB under a 1 MiB working budget. The fix adds
    // the three SID lengths to the projection before materialising, so the
    // projection is 192 MiB and the 1 MiB working budget refuses with kind
    // "provenance projection bytes".
    let big = "s".repeat(64 << 20);
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    module.set_provenance(Some(Provenance {
        producer: Some(big.clone()),
        timestamp_ms: 1,
        model: Some(big.clone()),
        tool: Some(big.clone()),
        parent: None,
        entries: Vec::new(),
    }));
    let image = encode(&module).expect("encode F2 module");
    let opts = DecodeOpts {
        limits: Limits {
            max_working_bytes: 1 << 20,
            max_string_bytes: 64 << 20,
            max_decoded_bytes: 256 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    // The projection runs inside Validated::new, so even validation refuses.
    let err = assert_refuses(
        validate_with(&image, opts),
        "a 1 MiB working budget must refuse a 192 MiB provenance projection",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("provenance projection bytes"),
        "the refusal must name the provenance-projection leg, got {err}"
    );
    let err = assert_refuses(
        decode_provenance_with(&image, opts),
        "decode_provenance_with(1 MiB working) must refuse a 192 MiB provenance projection",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("provenance projection bytes"),
        "the refusal must name the provenance-projection leg, got {err}"
    );
    // Boundary pin: the projection is exactly 3 x 64 MiB = 192 MiB (each SID
    // counted once), so a 192 MiB working budget admits it and one byte less
    // refuses. The raised-budget path also proves the fix does not over-refuse
    // legitimate large provenance: the decoded charge (192 MiB) fits the
    // 256 MiB max_decoded_bytes.
    let ok_opts = DecodeOpts {
        limits: Limits {
            max_working_bytes: 3 * (64 << 20),
            max_string_bytes: 64 << 20,
            max_decoded_bytes: 256 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    let prov = decode_provenance_with(&image, ok_opts)
        .expect("a 192 MiB working budget must admit exactly 3 x 64 MiB of SIDs")
        .expect("provenance present");
    assert_eq!(prov.producer.as_deref(), Some(big.as_str()));
    assert_eq!(prov.model.as_deref(), Some(big.as_str()));
    assert_eq!(prov.tool.as_deref(), Some(big.as_str()));
    let low_opts = DecodeOpts {
        limits: Limits {
            max_working_bytes: 3 * (64 << 20) - 1,
            max_string_bytes: 64 << 20,
            max_decoded_bytes: 256 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    let err = assert_refuses(
        decode_provenance_with(&image, low_opts),
        "a 192 MiB - 1 working budget must refuse a 192 MiB provenance projection",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("provenance projection bytes"),
        "the refusal must name the provenance-projection leg, got {err}"
    );
}

// ---- R2-INF-ENC-02 review round 2 (rework round 3), finding 3 -------
// (a) FX1's raise means nothing now pins that `encode()` (default
// profile) refuses the 5000 x 64 KiB bomb that `decode()` refuses --
// the round's headline invariant. (b) No test decoded an image whose
// charge exceeds the default 256 MiB with `verify_canonical: true`
// under a raised budget (`with_budget()` always sets it false) -- the
// exact F1+F2 interaction: the proof re-encodes at 327,680,000 B
// against a 512 MiB raise, and the decode materialises the same.

/// One 64 KiB string referenced by `n` `Str` nodes under one array
/// root, as a module (the image form is `shared_string_image(n)`).
fn shared_string_module(n: u32) -> InfinityModule {
    let shared = "s".repeat(64 * 1024);
    let mut module = InfinityModule::new();
    let mut elems = Vec::with_capacity(n as usize);
    for _ in 0..n {
        elems.push(module.push(Inode::Str(shared.clone())));
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    module
}

#[test]
fn inf01_shared_string_encode_refuses_the_default_budget() {
    // 5000 x 64 KiB = 327,680,000 decoded bytes from a ~246 KiB image:
    // `encode()` (default 256 MiB budget) must refuse with the
    // decoder's kind and limit, exactly as `decode()` refuses the
    // image. The string itself is interned once (64 KiB of string
    // bytes), so no other default ceiling trips.
    match encode(&shared_string_module(5000)) {
        Err(active_infinity::Error::Limit { kind, limit }) => {
            assert_eq!(kind, "decoded bytes");
            assert_eq!(limit, 256 << 20);
        }
        Err(other) => panic!(
            "encode of the 5000 x 64 KiB bomb must refuse with decoded bytes/268435456, got {other:?}"
        ),
        // Do not Debug-print the Ok side: the image is ~246 KiB.
        Ok(_) => panic!("encode of the 5000 x 64 KiB bomb must refuse, got Ok"),
    }
}

#[test]
fn inf01_shared_string_decodes_with_canonical_proof_under_raised_budget() {
    // The F1+F2 intersection: the image charges 327,680,000 decoded
    // bytes (over the default 256 MiB), so the canonical proof inside
    // `decode_with` must re-encode it under the caller's 512 MiB raise
    // (F1) and the decode must materialise it under the same raise
    // (F2). `with_budget()` always sets `verify_canonical: false`, so
    // the opts are written out here.
    let image = shared_string_image(5000);
    let decoded = decode_with(
        &image,
        DecodeOpts {
            limits: Limits {
                max_decoded_bytes: 512 << 20,
                ..Limits::default()
            },
            verify_hash: true,
            verify_canonical: true,
        },
    )
    .expect("raised budget with canonical proof decodes");
    let mut decoded_bytes = 0usize;
    for node in decoded.nodes() {
        if let Inode::Str(s) = node {
            decoded_bytes += s.len();
        }
    }
    assert_eq!(decoded_bytes, 5000 * 64 * 1024);
}

#[test]
fn r2_dec03r2_array_children_refuse_null_flood() {
    // CAND-R2-INF-DEC-03-R3-F2-CHILDREN (HIGH), found by F1 during the
    // 1028 fix and filed from the F2 fix record section 7: kind 7 (Array)
    // had NO arm in `check_decoded_budget`, so the elements Vec was never
    // charged. One Null, one Array root holding 2,097,152 copies of it:
    // image 8,388,912 bytes, `decode_with` returned Ok under a 1 MiB
    // budget while materialising 2,097,152 x 4 = 8,388,608 bytes of
    // elements Vec. The fix charges one `NodeId` (4 bytes, measured -- see
    // the probe in RUN 01 of the fix record) per child, so the total
    // charge is exactly 8,388,608 bytes and the 1 MiB budget refuses; the
    // exact boundary pins the charge (2,097,152 x 4 = 8,388,608 admits,
    // one byte less refuses). `capacity_hint` is exact (the min of the
    // child count and the children-table size), so the per-child charge IS
    // the materialised size, not a lower bound.
    //
    // NOTE on the profile: the node count leg (max_nodes 1<<22) and the
    // children count leg (max_children 1<<24) both admit the fixture, so
    // the plain 1 MiB profile reaches the decoded-budget leg directly -- no
    // limit has to be raised. The fixture charges nothing else: the one
    // Null costs 0, there are no bindings, no annotations, no provenance
    // and no extensions.
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let elems = vec![null; 2_097_152];
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode array children flood module");
    assert!(
        image.len() < 9_000_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // Setup: the full decode refuses under the same budget (the charge lives
    // in the shared pre-pass, so both paths agree).
    let err = assert_refuses(
        decode_with(&image, with_budget(1 << 20)),
        "a 1 MiB budget must refuse 8,388,608 bytes of Array children",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // The canonical proof path allocates it too (validate.rs:171 runs
    // decode_validated): the default path, which proves canonicality,
    // refuses under the same budget.
    let canonical_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    let err = assert_refuses(
        decode_with(&image, canonical_opts),
        "a 1 MiB budget with verify_canonical must refuse 8,388,608 bytes of Array children",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Boundary pin: exactly 2,097,152 x 4 = 8,388,608 bytes decodes (the
    // charge trips only when the total EXCEEDS the budget), one byte less
    // refuses.
    let decoded = decode_with(&image, with_budget(8_388_608))
        .expect("an 8,388,608-byte budget must admit exactly 2,097,152 x 4 bytes");
    let elems_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Array { elements } => Some(elements.len()),
            _ => None,
        })
        .expect("the decoded module has an Array root");
    assert_eq!(elems_len, 2_097_152);
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(8_388_607)),
        "an 8,388,607-byte budget must refuse 8,388,608 bytes of Array children",
    ));
    // ... and the no-opts/default path still succeeds: 8,388,608 bytes is
    // far under the 256 MiB default budget.
    let decoded = decode(&image).expect("default decode still succeeds");
    let elems_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Array { elements } => Some(elements.len()),
            _ => None,
        })
        .expect("the decoded module has an Array root");
    assert_eq!(elems_len, 2_097_152);
}

#[test]
fn r2_dec03r2_interpolate_parts_refuse_expr_flood() {
    // CAND-R2-INF-DEC-03-R3-F2-PARTS (HIGH), found by F1 during the
    // 1028 fix and filed from the F2 fix record section 7: kind 14
    // (Interpolate) charged only PART_LITERAL strings in its parts loop,
    // so `Expr` parts charged 0 while each allocates one `InterpPart`
    // (size_of::<InterpPart>(), 24 bytes on this 64-bit host -- see the
    // probe in RUN 01 of the fix record). One Null, one Interpolate root
    // with 65,536 `Expr` parts, all pointing at the one Null: image
    // 524,592 bytes, `decode_with` returned Ok under a 1 MiB budget while
    // materialising 65,536 x size_of::<InterpPart>() = 1,572,864 bytes of
    // parts Vec on this 64-bit host (786,432 on 32-bit, wasm32-wasip1
    // probe, probe1391). The fix charges one `InterpPart` per part, so
    // the total charge is exactly 65,536 x size_of::<InterpPart>() and
    // the 1 MiB budget refuses on 64-bit; the exact boundary pins the
    // charge, derived from size_of (row 1391), not hard-coded (the
    // derived charge admits, one byte less refuses).
    // `capacity_hint` is exact (the min of the part count and the
    // parts-table size), so the per-part charge IS the materialised
    // size, not a lower bound.
    //
    // NOTE on the profile: the node count leg (max_nodes 1<<22) and the
    // parts count leg (max_parts 1<<22) both admit the fixture, so the
    // plain 1 MiB profile reaches the decoded-budget leg directly -- no
    // limit has to be raised. The fixture charges nothing else: the one
    // Null costs 0, there are no bindings, no annotations, no provenance
    // and no extensions.
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let parts = vec![InterpPart::Expr(null); 65_536];
    let root = module.push(Inode::Interpolate { parts });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode interpolate parts flood module");
    assert!(
        image.len() < 600_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // The boundary value is derived from size_of, not hard-coded (row
    // 1391): 65,536 x size_of::<InterpPart>() -- 1,572,864 on this
    // 64-bit host, 786,432 on 32-bit (wasm32-wasip1 probe, probe1391:
    // InterpPart 12). A hard-coded 1,572,864 would pin the wrong boundary
    // there (the library charge uses the identical size_of expression, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target).
    let charge = 65_536u64 * std::mem::size_of::<InterpPart>() as u64;
    // Setup: the full decode refuses under the same budget (the charge lives
    // in the shared pre-pass, so both paths agree). The 1 MiB leg is
    // charge-relative (row 1319 re-scope #2, as in the encode mirror
    // below): on targets where the derived charge exceeds 1 MiB it
    // refuses as before; where it fits (32-bit, 786,432) the decode
    // admits under the 1 MiB budget, and the leg pins that admission
    // with the derived charge.
    if charge > (1 << 20) {
        let err = assert_refuses(
            decode_with(&image, with_budget(1 << 20)),
            &format!("a 1 MiB budget must refuse {charge} bytes of Interpolate parts"),
        );
        assert_limit(&err);
        assert!(
            err.to_string().contains("decoded bytes"),
            "the refusal must name the decoded-bytes budget, got {err}"
        );
    } else {
        let admit_1mib_msg = format!(
            "a 1 MiB budget must admit {charge} bytes of Interpolate parts: the derived charge fits the 1 MiB budget, so the leg admits on this target"
        );
        let _decoded = decode_with(&image, with_budget(1 << 20)).expect(&admit_1mib_msg);
    }
    // The canonical proof path allocates it too (validate.rs:171 runs
    // decode_validated): the default path, which proves canonicality,
    // refuses under the same budget.
    let canonical_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    if charge > (1 << 20) {
        let err = assert_refuses(
            decode_with(&image, canonical_opts),
            &format!(
                "a 1 MiB budget with verify_canonical must refuse {charge} bytes of Interpolate parts"
            ),
        );
        assert_limit(&err);
        assert!(
            err.to_string().contains("decoded bytes"),
            "the refusal must name the decoded-bytes budget, got {err}"
        );
    } else {
        let admit_1mib_msg = format!(
            "a 1 MiB budget with verify_canonical must admit {charge} bytes of Interpolate parts: the derived charge fits the 1 MiB budget, so the leg admits on this target"
        );
        let _decoded = decode_with(&image, canonical_opts).expect(&admit_1mib_msg);
    }
    // Boundary pin: exactly the derived charge decodes (the charge trips
    // only when the total EXCEEDS the budget), one byte less refuses.
    let admit_msg = format!(
        "a {charge}-byte budget must admit exactly 65,536 x {} bytes",
        std::mem::size_of::<InterpPart>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_msg);
    let parts_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Interpolate { parts } => Some(parts.len()),
            _ => None,
        })
        .expect("the decoded module has an Interpolate root");
    assert_eq!(parts_len, 65_536);
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Interpolate parts",
            charge - 1
        ),
    ));
    // ... and the no-opts/default path still succeeds: the derived charge
    // is far under the 256 MiB default budget.
    let decoded = decode(&image).expect("default decode still succeeds");
    let parts_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Interpolate { parts } => Some(parts.len()),
            _ => None,
        })
        .expect("the decoded module has an Interpolate root");
    assert_eq!(parts_len, 65_536);
}

#[test]
fn r2_dec03r2_interpolate_parts_refuse_empty_literal_flood() {
    // CAND-R2-INF-DEC-03-R3-F2-PARTS (HIGH), the Literal half of the
    // row's explicit decision: kind 14 charged only the literal TEXT
    // (the String payload, by length), so an empty `Literal` part
    // charged 0 while still materialising one `InterpPart`
    // (size_of::<InterpPart>(), 24 bytes on this 64-bit host) in the
    // parts Vec. The fix charges the slot per part for BOTH variants, on
    // top of the literal text -- and that is NOT a double count: the text
    // charge covers the String's heap payload (its length), while the
    // slot charge covers the `InterpPart` enum itself in the Vec,
    // disjoint memory (the same
    // split the kind-8|20 field arm makes between the `(String,
    // NodeId)` tuple and the name length). This test pins the Literal
    // slot charge in isolation: 65,536 EMPTY literals carry a zero text
    // charge, so the total is exactly 65,536 x size_of::<InterpPart>() =
    // 1,572,864 bytes on this 64-bit host (786,432 on 32-bit,
    // wasm32-wasip1 probe, probe1391) and the boundary pin (the derived
    // charge admits, one byte less refuses) can only pass if the slot
    // charge exists for `Literal` parts. The charge is derived from
    // size_of (row 1391), not hard-coded. The
    // `Expr` pin in the sibling test isolates the same slot charge for
    // `Expr` parts; the two pins together determine the per-part slot
    // charge for both variants exactly.
    //
    // NOTE on the profile: as in the sibling test, the node count leg
    // (max_nodes 1<<22) and the parts count leg (max_parts 1<<22) both
    // admit the fixture, so the plain 1 MiB profile reaches the
    // decoded-budget leg directly. The fixture charges nothing else:
    // the Interpolate root is the only node in the module (no Null is
    // built at all -- the literals point at the empty string), and
    // there are no bindings, no annotations, no provenance and no
    // extensions.
    let mut module = InfinityModule::new();
    let parts: Vec<InterpPart> = (0..65_536)
        .map(|_| InterpPart::Literal(String::new()))
        .collect();
    let root = module.push(Inode::Interpolate { parts });
    module.set_root(Some(root));
    let image = encode(&module).expect("encode interpolate literal flood module");
    assert!(
        image.len() < 600_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // The boundary value is derived from size_of, not hard-coded (row
    // 1391): 65,536 x size_of::<InterpPart>() -- 1,572,864 on this
    // 64-bit host, 786,432 on 32-bit (wasm32-wasip1 probe, probe1391:
    // InterpPart 12). A hard-coded 1,572,864 would pin the wrong boundary
    // there (the library charge uses the identical size_of expression, in
    // src/decode.rs `check_decoded_budget`, so the derived boundary tracks
    // it on every target). The 1 MiB leg is charge-relative (row 1319
    // re-scope #2, as in the encode mirror): on targets where the derived
    // charge exceeds 1 MiB it refuses as before; where it fits (32-bit,
    // 786,432) the decode admits under the 1 MiB budget, and the leg
    // pins that admission with the derived charge.
    let charge = 65_536u64 * std::mem::size_of::<InterpPart>() as u64;
    if charge > (1 << 20) {
        let err = assert_refuses(
            decode_with(&image, with_budget(1 << 20)),
            &format!("a 1 MiB budget must refuse {charge} bytes of empty Literal parts"),
        );
        assert_limit(&err);
        assert!(
            err.to_string().contains("decoded bytes"),
            "the refusal must name the decoded-bytes budget, got {err}"
        );
    } else {
        let admit_1mib_msg = format!(
            "a 1 MiB budget must admit {charge} bytes of empty Literal parts: the derived charge fits the 1 MiB budget, so the leg admits on this target"
        );
        let _decoded = decode_with(&image, with_budget(1 << 20)).expect(&admit_1mib_msg);
    }
    // Boundary pin: exactly the derived charge decodes, one byte less
    // refuses. The text charge is 0 throughout, so this pin isolates
    // the Literal slot charge.
    let admit_msg = format!(
        "a {charge}-byte budget must admit exactly 65,536 x {} bytes",
        std::mem::size_of::<InterpPart>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_msg);
    let parts_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Interpolate { parts } => Some(parts.len()),
            _ => None,
        })
        .expect("the decoded module has an Interpolate root");
    assert_eq!(parts_len, 65_536);
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of empty Literal parts",
            charge - 1
        ),
    ));
    // ... and the no-opts/default path still succeeds.
    let decoded = decode(&image).expect("default decode still succeeds");
    let parts_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Interpolate { parts } => Some(parts.len()),
            _ => None,
        })
        .expect("the decoded module has an Interpolate root");
    assert_eq!(parts_len, 65_536);
}

// ---- CAND-R2-INF-ENC-02-R3-MIRROR-01 (HIGH, row 1307) --------------------
// `check_prepared_decoded_budget` (`src/canonical.rs`) omitted three decoder
// slot charges, so `encode_with_limits` returned `Ok` for modules
// `decode_with` refuses under the SAME `Limits` profile. The three arms now
// mirror `decode::check_decoded_budget` term for term: one `NodeId` per
// Array child, one `InterpPart` per Interpolate part (on top of literal
// text), one `String` slot per type-enum member per referencing `SchemaField`
// (on top of member text). Each test below asserts the ENCODE side refuses
// under the same tight profile the decode side refuses under, pins the exact
// boundary (the charge trips only when the total EXCEEDS the budget), and
// round-trips the boundary image through `decode_with` under the same
// budget -- encode and decode charges are equal, not merely both over.
// The constraint-enum-item `String` slot is charged on BOTH sides
// (CAND-R2-INF-DEC-03-R3-F1-R1-F1, row 1234) and is pinned by
// `r2_inf_enc02_mirror1234_constraint_enum_slots_encode_refuses_tight_budget`
// below, the same way the three mirror arms are.

/// `Limits` identical to the default except for the decoded-bytes budget.
fn with_decoded_budget(max_decoded_bytes: u64) -> Limits {
    Limits {
        max_decoded_bytes,
        ..Limits::default()
    }
}

/// Assert an encode result refuses with the decoded-bytes budget, naming
/// the expected limit. An `Ok` (the pre-fix behaviour for the three mirror
/// gaps) or a refusal under any other kind fails loudly with the actual
/// outcome, so a wrong-ceiling trip cannot masquerade as the pin.
fn expect_encode_refuses_decoded_budget(
    result: Result<Vec<u8>, active_infinity::Error>,
    budget: u64,
    what: &str,
) {
    match result {
        Err(active_infinity::Error::Limit { kind, limit }) => {
            assert_eq!(kind, "decoded bytes", "{what}: wrong kind: {kind}");
            assert_eq!(limit, budget, "{what}: wrong limit: {limit}");
        }
        Err(other) => panic!("{what}: must refuse with decoded bytes/{budget}, got {other:?}"),
        Ok(_) => panic!("{what}: must refuse with decoded bytes/{budget}, got Ok"),
    }
}

/// A module whose root is an `Array` of `fields` `SchemaField` nodes, each
/// naming the same `members`-member empty enum type (interned to one type
/// entry). Same builder as `type_enum_flood_image`, returning the module so
/// the caller can encode it under its own profile.
fn type_enum_flood_module(fields: u32, members: usize) -> InfinityModule {
    let members_vec = vec![String::new(); members];
    let mut module = InfinityModule::new();
    let mut elems = Vec::with_capacity(fields as usize);
    for _ in 0..fields {
        let id = module.push(Inode::SchemaField(SchemaFieldSpec::bare(TypeSpec::Enum(
            members_vec.clone(),
        ))));
        elems.push(id);
    }
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    module
}

#[test]
fn r2_inf_enc02_mirror1307_array_children_encode_refuses_tight_budget() {
    // CAND-R2-INF-ENC-02-R3-MIRROR-01 (HIGH, row 1307): `Inode::Array` had
    // NO arm in `check_prepared_decoded_budget`, so 2,097,152 `Null`
    // children charged 0 at encode while `decode_with` charges one `NodeId`
    // per child -- 2,097,152 x size_of::<NodeId>() bytes, 8,388,608 on
    // this 64-bit host. The 1 MiB leg holds on every target (NodeId is 4
    // bytes on 32-bit too, measured on wasm32-wasip1 in step zero), so it
    // stays a plain refusal leg -- no charge-relative branch is needed
    // here. Same fixture as `r2_dec03r2_array_children_refuse_null_flood`,
    // asserted here on the ENCODE side under the SAME 1 MiB profile, plus
    // the exact boundary (the derived charge admits, one byte less
    // refuses) and the decode round-trip of the boundary image under the
    // same budget, so the encode charge is pinned equal to the decode
    // charge, not merely over.
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let elems = vec![null; 2_097_152];
    let root = module.push(Inode::Array { elements: elems });
    module.set_root(Some(root));
    // The boundary is derived from size_of, not hard-coded (row 1319):
    // 2,097,152 x size_of::<NodeId>() -- 8,388,608 on this 64-bit host.
    let charge = 2_097_152u64 * std::mem::size_of::<NodeId>() as u64;
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(1 << 20)),
        1 << 20,
        &format!("a 1 MiB budget must refuse {charge} bytes of Array children at encode"),
    );
    // Exact boundary: the derived charge admits (the charge trips only
    // when the total EXCEEDS the budget), one byte less refuses.
    let admit_encode_msg = format!(
        "a {charge}-byte budget must admit exactly 2,097,152 x {} bytes at encode",
        std::mem::size_of::<NodeId>()
    );
    let image = encode_with_limits(&module, with_decoded_budget(charge)).expect(&admit_encode_msg);
    let admit_decode_msg = format!(
        "a {charge}-byte budget must admit exactly 2,097,152 x {} bytes at decode",
        std::mem::size_of::<NodeId>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_decode_msg);
    let elems_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Array { elements } => Some(elements.len()),
            _ => None,
        })
        .expect("the decoded module has an Array root");
    assert_eq!(elems_len, 2_097_152);
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(charge - 1)),
        charge - 1,
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Array children at encode",
            charge - 1
        ),
    );
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Array children at decode",
            charge - 1
        ),
    ));
}

#[test]
fn r2_inf_enc02_mirror1307_interpolate_parts_encode_refuses_tight_budget() {
    // CAND-R2-INF-ENC-02-R3-MIRROR-01 (HIGH, row 1307): `Inode::Interpolate`
    // charged literal text only at encode, so 65,536 `Expr` parts charged 0
    // while `decode_with` charges one `InterpPart` per part --
    // 65,536 x size_of::<InterpPart>() bytes, 1,572,864 on this 64-bit
    // host -- under a 1 MiB profile. Same fixture as
    // `r2_dec03r2_interpolate_parts_refuse_expr_flood`, asserted here on the
    // ENCODE side under the SAME 1 MiB profile, plus the exact boundary and
    // the decode round-trip of the boundary image under the same budget.
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let parts = vec![InterpPart::Expr(null); 65_536];
    let root = module.push(Inode::Interpolate { parts });
    module.set_root(Some(root));
    // The charge is derived from size_of, not hard-coded (row 1319):
    // 65,536 x size_of::<InterpPart>() -- 1,572,864 on this 64-bit host.
    // The 1 MiB leg is charge-relative (coordinator decision, row 1319
    // re-scope #2): on targets where the derived charge exceeds 1 MiB it
    // refuses as before; where it fits (32-bit, measured 786,432 in step
    // zero) the encode admits under the 1 MiB budget, and the leg pins
    // that admission with the derived charge. No target widths are
    // hard-coded anywhere -- the same principle the row enforces.
    let charge = 65_536u64 * std::mem::size_of::<InterpPart>() as u64;
    if charge > (1 << 20) {
        expect_encode_refuses_decoded_budget(
            encode_with_limits(&module, with_decoded_budget(1 << 20)),
            1 << 20,
            &format!("a 1 MiB budget must refuse {charge} bytes of Interpolate parts at encode"),
        );
    } else {
        let admit_msg = format!(
            "a 1 MiB budget must admit {charge} bytes of Interpolate parts at encode: the derived charge fits the 1 MiB budget, so the leg admits on this target"
        );
        let _image = encode_with_limits(&module, with_decoded_budget(1 << 20)).expect(&admit_msg);
    }
    // Exact boundary: the derived charge admits, one byte less refuses.
    // This pins the encode==decode charge equality on every target.
    let admit_encode_msg = format!(
        "a {charge}-byte budget must admit exactly 65,536 x {} bytes at encode",
        std::mem::size_of::<InterpPart>()
    );
    let image = encode_with_limits(&module, with_decoded_budget(charge)).expect(&admit_encode_msg);
    let admit_decode_msg = format!(
        "a {charge}-byte budget must admit exactly 65,536 x {} bytes at decode",
        std::mem::size_of::<InterpPart>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_decode_msg);
    let parts_len = decoded
        .nodes()
        .iter()
        .find_map(|node| match node {
            Inode::Interpolate { parts } => Some(parts.len()),
            _ => None,
        })
        .expect("the decoded module has an Interpolate root");
    assert_eq!(parts_len, 65_536);
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(charge - 1)),
        charge - 1,
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Interpolate parts at encode",
            charge - 1
        ),
    );
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Interpolate parts at decode",
            charge - 1
        ),
    ));
}

#[test]
fn r2_inf_enc02_mirror1307_type_enum_slots_encode_refuses_tight_budget() {
    // CAND-R2-INF-ENC-02-R3-MIRROR-01 (HIGH, row 1307): `Inode::SchemaField`
    // charged enum member text only at encode, so one field naming a
    // 65,536-empty-member enum charged 0 while `decode_with` charges one
    // `String` slot per member per referencing field --
    // 65,536 x size_of::<String>() bytes, 1,572,864 on this 64-bit host,
    // plus the Array root's one child (size_of::<NodeId>(), 4 bytes),
    // 1,572,868 under a 1 MiB profile. Same fixture as
    // `r2_dec03r2f1_type_enum_slots_refuse_empty_member_flood`, asserted here
    // on the ENCODE side under the SAME 1 MiB profile, plus the exact
    // boundary (which pins the SUM of the member-slot charge and the
    // Array-children charge) and the decode round-trip under the same budget.
    let module = type_enum_flood_module(1, 65_536);
    // The charge is derived from size_of, not hard-coded (row 1319):
    // 65,536 x size_of::<String>() + 1 x size_of::<NodeId>() (the Array
    // root's one child) -- 1,572,868 on this 64-bit host. The 1 MiB leg
    // is charge-relative (coordinator decision, row 1319 re-scope #2): on
    // targets where the derived charge exceeds 1 MiB it refuses as
    // before; where it fits (32-bit, measured 786,436 in step zero) the
    // encode admits under the 1 MiB budget, and the leg pins that
    // admission with the derived charge. No target widths are hard-coded
    // anywhere -- the same principle the row enforces.
    let charge =
        65_536u64 * std::mem::size_of::<String>() as u64 + std::mem::size_of::<NodeId>() as u64;
    if charge > (1 << 20) {
        expect_encode_refuses_decoded_budget(
            encode_with_limits(&module, with_decoded_budget(1 << 20)),
            1 << 20,
            &format!(
                "a 1 MiB budget must refuse {charge} bytes of type-enum member Strings at encode"
            ),
        );
    } else {
        let admit_msg = format!(
            "a 1 MiB budget must admit {charge} bytes of type-enum member Strings at encode: the derived charge fits the 1 MiB budget, so the leg admits on this target"
        );
        let _image = encode_with_limits(&module, with_decoded_budget(1 << 20)).expect(&admit_msg);
    }
    // Exact boundary: the derived charge admits, one byte less refuses.
    // This pins the encode==decode charge equality on every target.
    let admit_encode_msg = format!(
        "a {charge}-byte budget must admit exactly 65,536 x {} + 1 x {} bytes at encode",
        std::mem::size_of::<String>(),
        std::mem::size_of::<NodeId>()
    );
    let image = encode_with_limits(&module, with_decoded_budget(charge)).expect(&admit_encode_msg);
    let admit_decode_msg = format!(
        "a {charge}-byte budget must admit exactly 65,536 x {} + 1 x {} bytes at decode",
        std::mem::size_of::<String>(),
        std::mem::size_of::<NodeId>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_decode_msg);
    let (fields, members) = count_type_enum_slots(&decoded);
    assert_eq!(fields, 1);
    assert_eq!(members, 65_536);
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(charge - 1)),
        charge - 1,
        &format!(
            "a {}-byte budget must refuse {charge} bytes of type-enum member Strings at encode",
            charge - 1
        ),
    );
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of type-enum member Strings at decode",
            charge - 1
        ),
    ));
}

#[test]
fn r2_inf_enc02_mirror1389_table_field_tuple_encode_decode_boundary() {
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F2-R1-F2 (LOW, row 1389): the
    // mirror test's Table assertion proved only that the bare
    // `size_of::<NodeId>()` form is ABSENT from the Table arm -- deleting
    // the tuple charge from the Table/SchemaTable arm, or the whole arm,
    // left the gate green (the row-1389 probe proves it live), while the
    // encode side then under-charges by 32 B per field: encode `Ok`,
    // same-profile decode `Limit`. This test is the Table arm's
    // exact-boundary encode/decode pin, the analogue of the three row-1307
    // exact-boundary encode tests above (Array children, Interpolate parts,
    // type-enum member slots): one Table root with N distinct one-char
    // fields, all pointing at one shared Null. The charge is derived from
    // size_of, not hard-coded (row 1319): N x
    // (size_of::<(String, NodeId)>() + 1) -- 52 x 33 = 1,716 on this
    // 64-bit host. The fixture charges nothing else: Null nodes cost 0,
    // the Table is the root so there is no Array-children charge, and there
    // are no bindings, annotations, provenance or extensions -- so the
    // boundary pins the field-tuple charge in isolation, not a sum. (Field
    // names need only be distinct -- DuplicateField is the only name rule
    // -- so 52 distinct one-char ASCII names fit one Table.)
    let names: Vec<String> = ('a'..='z')
        .chain('A'..='Z')
        .map(|c| c.to_string())
        .collect();
    let count = names.len() as u64;
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let fields: Vec<(String, NodeId)> = names.into_iter().map(|name| (name, null)).collect();
    let root = module.push(Inode::Table { fields });
    module.set_root(Some(root));
    // The charge is derived from size_of, not hard-coded (row 1319):
    // count x (size_of::<(String, NodeId)>() + 1) -- 52 x 33 = 1,716 on
    // this 64-bit host.
    let charge = count * (std::mem::size_of::<(String, NodeId)>() as u64 + 1);
    // Exact boundary: the derived charge admits at encode (the charge
    // trips only when the total EXCEEDS the budget), one byte less refuses;
    // the decode round-trip under the same budget pins encode==decode.
    let admit_encode_msg = format!(
        "a {charge}-byte budget must admit exactly {count} x {} bytes at encode",
        std::mem::size_of::<(String, NodeId)>() + 1
    );
    let image = encode_with_limits(&module, with_decoded_budget(charge)).expect(&admit_encode_msg);
    let admit_decode_msg = format!(
        "a {charge}-byte budget must admit exactly {count} x {} bytes at decode",
        std::mem::size_of::<(String, NodeId)>() + 1
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_decode_msg);
    let (tables, fields, schema_tables, schema_fields) = count_table_fields(&decoded);
    assert_eq!(tables, 1);
    assert_eq!(fields, count as usize);
    assert_eq!(schema_tables, 0);
    assert_eq!(schema_fields, 0);
    assert!(
        decoded
            .nodes()
            .iter()
            .filter_map(|node| match node {
                Inode::Table { fields } => Some(fields),
                _ => None,
            })
            .flat_map(|fields| fields.iter().map(|(name, _)| name.len()))
            .all(|len| len == 1),
        "every boundary field name must be one char"
    );
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(charge - 1)),
        charge - 1,
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Table field tuples at encode",
            charge - 1
        ),
    );
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of Table field tuples at decode",
            charge - 1
        ),
    ));
    // Names-only budget: without the tuple charge the fixture would cost
    // count x 1 bytes and admit here -- this leg pins that the tuple charge
    // is present at all, not just its exact size.
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(count)),
        "a names-only budget must refuse the Table field tuples at decode",
    ));
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(count)),
        count,
        "a names-only budget must refuse the Table field tuples at encode",
    );
    // ... and the default path still succeeds.
    let decoded = decode(&image).expect("default decode still succeeds");
    assert_eq!(count_table_fields(&decoded).1, count as usize);
}

#[test]
fn r2_inf_enc02_mirror1307_strict_canary_encode_refuses() {
    // CAND-R2-INF-ENC-02-R3-MIRROR-01 (HIGH, row 1307) -- the strict canary
    // from the row-1296 round-3 review (F1), re-scoped by row 1319: 15,000
    // empty enum members shared by 6 referencing `SchemaField`s under
    // `Limits::strict()`: 6 x 15,000 x size_of::<String>() bytes of member
    // `String`s plus 6 x size_of::<NodeId>() Array children -- 2,160,024
    // on this 64-bit host -- over the strict 1 MiB budget. The member
    // count is deliberately below the strict aux ceiling (15,000 <
    // Limits::strict().max_aux, 16,384 -- asserted below), so the aux
    // check cannot fire first: the refusal below is the decoded-bytes
    // budget, not aux. (The pre-1319 fixture, 3 x 16,384 members, sat
    // exactly ON the strict aux ceiling, aux == 16,384; step zero
    // measured aux == members exactly, encode AND decode.) Pre-fix
    // `encode_with_limits(strict)` returned `Ok` (131,496 B image for the
    // old 3 x 16,384 fixture) while `decode_with` with the same strict
    // limits refused with "decoded bytes limit 1048576 exceeded".
    let fields = 6u32;
    let members = 15_000usize;
    let module = type_enum_flood_module(fields, members);
    // Aux headroom (row 1319): one AUX_TYPE_ENUM_ITEM per enum member
    // (step zero: aux == members), so the fixture's aux is `members` --
    // strictly below strict max_aux, read from the profile, never
    // hard-coded.
    let strict_aux = Limits::strict().max_aux as usize;
    assert!(
        members < strict_aux,
        "the canary's aux count ({members}, one per enum member) must fit strict max_aux ({strict_aux}) so the refusal is the decoded-bytes budget, not aux"
    );
    // The charge is derived from size_of, not hard-coded (row 1319):
    // 6 x 15,000 x size_of::<String>() + 6 x size_of::<NodeId>() --
    // 2,160,024 on this 64-bit host.
    let charge = fields as u64 * members as u64 * std::mem::size_of::<String>() as u64
        + fields as u64 * std::mem::size_of::<NodeId>() as u64;
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, Limits::strict()),
        1 << 20,
        &format!("strict encode must refuse {charge} bytes of type-enum member Strings"),
    );
    // The fixture itself is valid: the default profile admits it (the
    // derived charge is far under 256 MiB), and the same-profile strict
    // decode leg refuses the default-encoded image with the
    // decoded-bytes budget.
    let image = encode(&module).expect("the strict-canary module fits the default profile");
    let err = assert_refuses(
        decode_with(
            &image,
            DecodeOpts {
                limits: Limits::strict(),
                verify_hash: true,
                verify_canonical: false,
            },
        ),
        &format!("strict decode must refuse {charge} bytes of type-enum member Strings"),
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the strict decode refusal must name the decoded-bytes budget, got {err}"
    );
}

#[test]
fn r2_inf_enc02_mirror1307_default_profile_enum_fanout_encode_refuses() {
    // CAND-R2-INF-ENC-02-R3-MIRROR-01 (HIGH, row 1307) -- the
    // default-profile instance from the row-1296 round-3 review: 11
    // `SchemaField` nodes sharing one empty-member enum charge 0 at encode
    // pre-fix but 11 x members x size_of::<String>() bytes at decode, over
    // the 256 MiB default budget (plus 11 x size_of::<NodeId>() Array
    // children). `encode` (default profile) must refuse with the
    // decoder's kind and limit -- the same mirror backs `encode`. The
    // member count is derived from size_of (row 1319), not hard-coded:
    // the smallest count whose derived charge exceeds 256 MiB on every
    // target -- 1,016,801 on this 64-bit host, for a derived charge of
    // 268,435,508 bytes including the 11 Array children.
    let fields = 11u32;
    let members =
        ((256 << 20) / (fields as u64 * std::mem::size_of::<String>() as u64) + 1) as usize;
    let module = type_enum_flood_module(fields, members);
    // The charge is derived from size_of, not hard-coded (row 1319):
    // 11 x members x size_of::<String>() + 11 x size_of::<NodeId>().
    let charge = fields as u64 * members as u64 * std::mem::size_of::<String>() as u64
        + fields as u64 * std::mem::size_of::<NodeId>() as u64;
    // The derived charge exceeds the default 256 MiB budget on every
    // target by construction (members is the smallest count past it).
    assert!(
        charge > (256 << 20),
        "the derived fanout charge ({charge}) must exceed the 256 MiB default budget"
    );
    expect_encode_refuses_decoded_budget(
        encode(&module),
        256 << 20,
        &format!("default encode must refuse {charge} bytes of type-enum member Strings"),
    );
    // Exact boundary (row 1392): the derived charge admits, one byte less
    // refuses. This pins the encode==decode charge equality for the fanout
    // leg on every target, the same way the Interpolate leg does.
    let admit_encode_msg = format!(
        "a {charge}-byte budget must admit {charge} bytes of type-enum member Strings at encode"
    );
    let _image = encode_with_limits(&module, with_decoded_budget(charge)).expect(&admit_encode_msg);
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(charge - 1)),
        charge - 1,
        &format!(
            "a {}-byte budget must refuse {charge} bytes of type-enum member Strings at encode",
            charge - 1
        ),
    );
}

/// One `Constrained` node (kind 17, ENUM) with `items` copies of the
/// one-byte string `"a"`, targeting one `Null` node, as the root.
fn constrained_enum_flood_module(items: usize) -> InfinityModule {
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let constrained = module.push(Inode::Constrained {
        target: null,
        constraint: Constraint::Enum(vec!["a".to_string(); items]),
    });
    module.set_root(Some(constrained));
    module
}

/// The `constrained_enum_flood_module` image, encoded under the default
/// budget: the post-fix charge for 1,048,576 items is far under the 256 MiB
/// default on every target, so plain `encode` builds it.
fn constrained_enum_flood_image(items: usize) -> Vec<u8> {
    encode(&constrained_enum_flood_module(items)).expect("encode constrained-enum module")
}

/// Constraint enum items in a decoded module.
fn count_constraint_enum_items(module: &InfinityModule) -> usize {
    let mut items = 0usize;
    for node in module.nodes() {
        if let Inode::Constrained {
            constraint: Constraint::Enum(values),
            ..
        } = node
        {
            items += values.len();
        }
    }
    items
}

#[test]
fn r2_dec03r3_f1r1_f1_constraint_enum_slots_refuse_one_byte_flood() {
    // CAND-R2-INF-DEC-03-R3-F1-R1-F1 (HIGH, row 1234; review of the 1027 fix,
    // finding 1): one Constrained node (kind 17, ENUM) with 1,048,576
    // one-byte enum items. Pre-fix `check_decoded_budget` charged only the
    // item text -- 1,048,576 bytes, exactly the 1 MiB budget, and the charge
    // trips only when the total EXCEEDS the budget, so the image decoded
    // while materialising one `String` slot per item on top of the text.
    // Post-fix each item charges `size_of::<String>()` on top of its text.
    //
    // NOTE on the profile: the node count leg (max_nodes 1<<22) and the aux
    // count leg (max_aux 1<<24) both admit the fixture, so the plain 1 MiB
    // profile reaches the decoded-budget leg directly. The fixture charges
    // nothing else: the Constrained node is the root (no Array children),
    // the target Null charges 0, and there are no bindings, annotations,
    // provenance or extensions.
    let image = constrained_enum_flood_image(1_048_576);
    assert!(
        image.len() < 9_000_000,
        "image must stay small: {}",
        image.len()
    );
    validate(&image).expect("the image is structurally valid");
    // Flood refusal, lenient path: 1,048,576 x (size_of::<String>() + 1)
    // bytes under a 1 MiB budget.
    let err = assert_refuses(
        decode_with(&image, with_budget(1 << 20)),
        "a 1 MiB budget must refuse 1,048,576 x (size_of::<String>() + 1) bytes of constraint enum-item Strings",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // The canonical proof path refuses under the same budget too.
    let canonical_opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: 1 << 20,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: true,
    };
    let err = assert_refuses(
        decode_with(&image, canonical_opts),
        "a 1 MiB budget with verify_canonical must refuse 1,048,576 x (size_of::<String>() + 1) bytes of constraint enum-item Strings",
    );
    assert_limit(&err);
    assert!(
        err.to_string().contains("decoded bytes"),
        "the refusal must name the decoded-bytes budget, got {err}"
    );
    // Exact boundary: the charge is derived from size_of, not hard-coded
    // (row 1319): 1,048,576 x (size_of::<String>() + 1). A budget of exactly
    // that admits (the charge trips only when the total EXCEEDS the budget);
    // one byte less refuses.
    let charge = 1_048_576u64 * (std::mem::size_of::<String>() as u64 + 1);
    let decoded = decode_with(&image, with_budget(charge)).expect(
        "a charge-byte budget must admit exactly 1,048,576 x (size_of::<String>() + 1) bytes",
    );
    assert_eq!(count_constraint_enum_items(&decoded), 1_048_576);
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        "a charge-minus-one budget must refuse 1,048,576 x (size_of::<String>() + 1) bytes of constraint enum-item Strings",
    ));
    // ... and the no-opts/default path still succeeds: the charge is far
    // under the 256 MiB default budget.
    let decoded = decode(&image).expect("default decode still succeeds");
    assert_eq!(count_constraint_enum_items(&decoded), 1_048_576);
}

#[test]
fn r2_dec03r3_f1r1_f1_constraint_enum_slots_boundary_pins_slot_charge() {
    // CAND-R2-INF-DEC-03-R3-F1-R1-F1 (HIGH, row 1234) + row 1443 (LOW): the
    // boundary test the row-1342 review found missing -- an `Enum`
    // constraint of N EMPTY items whose accepted charge is exactly the
    // text-only total (0). Pre-fix the slot was uncharged, so any budget
    // admitted; post-fix each empty item charges one `String` slot, so the
    // exact slot charge admits and one byte less refuses, on BOTH sides.
    // The fixture charges nothing else (root Constrained node, Null target).
    let items = 1_000usize;
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let constrained = module.push(Inode::Constrained {
        target: null,
        constraint: Constraint::Enum(vec![String::new(); items]),
    });
    module.set_root(Some(constrained));
    let charge = items as u64 * std::mem::size_of::<String>() as u64;
    // Decode side: the exact slot charge admits, one byte less refuses.
    let image = encode(&module).expect("encode empty-item constrained-enum module");
    let decoded = decode_with(&image, with_budget(charge)).expect(
        "a charge-byte budget must admit exactly 1,000 empty enum items x size_of::<String>()",
    );
    assert_eq!(count_constraint_enum_items(&decoded), items);
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        "a charge-minus-one budget must refuse 1,000 empty enum items x size_of::<String>()",
    ));
    // Encode side: the same boundary, under the same Limits profile.
    encode_with_limits(&module, with_decoded_budget(charge)).expect(
        "a charge-byte budget must admit exactly 1,000 empty enum items x size_of::<String>() at encode",
    );
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(charge - 1)),
        charge - 1,
        "a charge-minus-one budget must refuse 1,000 empty enum items x size_of::<String>() at encode",
    );
}

#[test]
fn r2_dec03r3_f1r1_f1_r1_f1_enum_capacity_exact_for_non_power_of_two_count() {
    // CAND-R2-INF-DEC-03-R3-F1-R1-F1-R1-F1 (LOW, row 1502; row 1234 formal
    // review, finding 1): `decode_constraint` used to reserve
    // `Vec::with_capacity(len)` for EVERY constraint kind, so Pattern/Custom
    // held one uncharged `String` slot and MinMax up to two, dropped on
    // return. The fix reserves only for ENUM. This test pins the ENUM side:
    // decode a non-power-of-two ENUM item count (5 -- not a power of two, so
    // exact reservation is distinguished from doubling growth, which would
    // retain capacity 8) and assert `values.capacity() == values.len()`.
    // The fixture charges nothing else (root Constrained node, Null target).
    let items = 5usize;
    let image = constrained_enum_flood_image(items);
    let decoded = decode(&image).expect("decode 5-item constrained-enum module");
    let mut saw_enum = false;
    for node in decoded.nodes() {
        if let Inode::Constrained {
            constraint: Constraint::Enum(values),
            ..
        } = node
        {
            assert_eq!(values.len(), items);
            assert_eq!(
                values.capacity(),
                values.len(),
                "ENUM values must reserve exactly the item count (5, non-power-of-two)"
            );
            saw_enum = true;
        }
    }
    assert!(
        saw_enum,
        "the decoded module must contain the ENUM constraint"
    );
}

/// A module whose root is a Constrained node over a Null target carrying
/// `constraint` (same shape as `constrained_enum_flood_module`, but for
/// any constraint kind -- the ENUM builder is Enum-only).
fn constrained_module(constraint: Constraint) -> InfinityModule {
    let mut module = InfinityModule::new();
    let null = module.push(Inode::Null);
    let constrained = module.push(Inode::Constrained {
        target: null,
        constraint,
    });
    module.set_root(Some(constrained));
    module
}

/// The `constrained_module` image, encoded under the default budget: the
/// post-fix charge for these tiny fixtures is far under the 256 MiB
/// default on every target, so plain `encode` builds them.
fn constrained_image(constraint: Constraint) -> Vec<u8> {
    encode(&constrained_module(constraint)).expect("encode constrained module")
}

/// Assert the decoded module's root Constrained node carries exactly
/// `want` (proves the measured decode really materialised that
/// constraint, not some other module).
fn assert_constraint(decoded: &InfinityModule, want: &Constraint) {
    let mut saw = false;
    for node in decoded.nodes() {
        if let Inode::Constrained { constraint, .. } = node {
            assert_eq!(
                constraint, want,
                "decoded constraint must match the fixture"
            );
            saw = true;
        }
    }
    assert!(saw, "the decoded module must contain the constraint");
}

#[test]
fn r2_dec03r3_f1r1_f1_r1_f1_r1_f1_non_enum_constraints_reserve_no_string_slots() {
    // CAND-R2-INF-DEC-03-R3-F1-R1-F1-R1-F1 (LOW, row 1516; the row-1502
    // test-gap row): the row-1502 ENUM test pins only the ENUM side -- it
    // decodes a 5-item ENUM and asserts capacity == len == 5, which holds
    // under BOTH the fixed code and the old unconditional reservation, so
    // it is blind to restoring `Vec::with_capacity(len)` for every kind.
    // This test pins the NON-ENUM side at the decode level: it decodes a
    // two-bound MinMax, a Pattern, a Custom and an Odd constraint and
    // counts, with the thread-local allocation guard above, the
    // allocations of exactly `len * size_of::<String>()` bytes the decode
    // performs -- two slots for MinMax, one slot for Pattern/Custom. The
    // reservation is unobservable through the public API for non-ENUM
    // kinds (`items` is dropped inside `decode_constraint`), so the guard
    // observes the allocation itself. Lenient decode
    // (`verify_canonical: false`) runs `decode_constraint` exactly once
    // per Constrained node (default decode runs it twice: canonical proof
    // + decode), so one measured decode performs exactly one reservation.
    // The Odd control (len 0, so no reservation under either version) is
    // the otherwise-equivalent ENUM-free baseline every other kind is
    // compared against. The 5-item ENUM decode is the positive control:
    // its items vector IS reserved (five slots), so the guard must see
    // exactly one five-slot allocation -- proving the zero assertions
    // below cannot pass vacuously. Measured on the fixed code (probe,
    // row 1516 checks log, 5 identical reps x 2 processes): lenient
    // MinMax gross 520 with zero 1-/2-slot allocs, Pattern gross 527
    // with zero 1-slot allocs, Custom gross 533 with zero 1-slot allocs,
    // Odd gross 502 with zero 1-/2-slot allocs, ENUM gross 680 with
    // exactly one 5-slot alloc. Under the full revert the probe measured
    // MinMax +1 two-slot alloc (gross 568), Pattern/Custom +1 one-slot
    // alloc each (gross 551/557), Odd and ENUM unchanged.
    let lenient_opts = || DecodeOpts {
        limits: Limits::default(),
        verify_hash: true,
        verify_canonical: false,
    };
    // One lenient decode of `image`: the decoded module plus (gross
    // bytes, one-slot allocs, two-slot allocs, five-slot allocs) on this
    // thread. The decoded value is dropped outside the window (after the
    // guard is dropped), so its drop allocates nothing counted.
    let measure = |image: &[u8]| -> (InfinityModule, usize, usize, usize, usize) {
        let guard = MeasureGuard::start();
        let decoded = decode_with(image, lenient_opts()).expect("decode constrained module");
        drop(guard);
        let (gross, c1, c2, c5) = alloc_counts();
        (decoded, gross, c1, c2, c5)
    };
    // The Odd control first: len 0, no reservation under either version.
    let odd_image = constrained_image(Constraint::Odd);
    let (odd_decoded, odd_gross, odd_c1, odd_c2, _) = measure(&odd_image);
    assert_constraint(&odd_decoded, &Constraint::Odd);
    assert_eq!(
        odd_c1, 0,
        "Odd decode must perform no one-slot allocation (control)"
    );
    assert_eq!(
        odd_c2, 0,
        "Odd decode must perform no two-slot allocation (control)"
    );
    println!("1516 Odd control: gross={odd_gross} one-slot={odd_c1} two-slot={odd_c2}");
    // Two-bound MinMax: the old code reserved two `String` slots here.
    let minmax = Constraint::MinMax {
        min: Some(-5),
        max: Some(100),
    };
    let (minmax_decoded, minmax_gross, minmax_c1, minmax_c2, _) =
        measure(&constrained_image(minmax.clone()));
    assert_constraint(&minmax_decoded, &minmax);
    assert_eq!(
        minmax_c2, odd_c2,
        "two-bound MinMax decode must perform no two-slot allocation (old code reserved 2 String slots)"
    );
    assert_eq!(
        minmax_c2, 0,
        "two-bound MinMax decode must perform no two-slot allocation (old code reserved 2 String slots)"
    );
    assert_eq!(
        minmax_c1, 0,
        "two-bound MinMax decode must perform no one-slot allocation"
    );
    println!("1516 MinMax: gross={minmax_gross} one-slot={minmax_c1} two-slot={minmax_c2}");
    // Pattern: the old code reserved one `String` slot here.
    let pattern = Constraint::Pattern("^[a-z]+$".to_string());
    let (pattern_decoded, pattern_gross, pattern_c1, _, _) =
        measure(&constrained_image(pattern.clone()));
    assert_constraint(&pattern_decoded, &pattern);
    assert_eq!(
        pattern_c1, odd_c1,
        "Pattern decode must perform no one-slot allocation (old code reserved 1 String slot)"
    );
    assert_eq!(
        pattern_c1, 0,
        "Pattern decode must perform no one-slot allocation (old code reserved 1 String slot)"
    );
    println!("1516 Pattern: gross={pattern_gross} one-slot={pattern_c1}");
    // Custom: the old code reserved one `String` slot here.
    let custom = Constraint::Custom("custom-payload".to_string());
    let (custom_decoded, custom_gross, custom_c1, _, _) =
        measure(&constrained_image(custom.clone()));
    assert_constraint(&custom_decoded, &custom);
    assert_eq!(
        custom_c1, odd_c1,
        "Custom decode must perform no one-slot allocation (old code reserved 1 String slot)"
    );
    assert_eq!(
        custom_c1, 0,
        "Custom decode must perform no one-slot allocation (old code reserved 1 String slot)"
    );
    println!("1516 Custom: gross={custom_gross} one-slot={custom_c1}");
    // Positive control: the 5-item ENUM items vector IS reserved, so the
    // guard must see exactly one five-slot allocation.
    let enum_values: Vec<String> = ["a", "b", "c", "d", "e"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let (enum_decoded, enum_gross, enum_c1, enum_c2, enum_c5) =
        measure(&constrained_image(Constraint::Enum(enum_values)));
    assert_eq!(
        enum_c5, 1,
        "5-item ENUM decode must perform exactly one five-slot allocation (the reserved items vector)"
    );
    assert_eq!(
        enum_c1, 0,
        "5-item ENUM decode must perform no one-slot allocation"
    );
    assert_eq!(
        enum_c2, 0,
        "5-item ENUM decode must perform no two-slot allocation"
    );
    assert_eq!(
        count_constraint_enum_items(&enum_decoded),
        5,
        "the decoded module must contain the 5-item ENUM constraint"
    );
    println!(
        "1516 ENUM positive control: gross={enum_gross} one-slot={enum_c1} two-slot={enum_c2} five-slot={enum_c5}"
    );
}
#[test]
fn r2_inf_enc02_mirror1234_constraint_enum_slots_encode_refuses_tight_budget() {
    // CAND-R2-INF-DEC-03-R3-F1-R1-F1 (HIGH, row 1234): `Inode::Constrained`
    // charged enum-item text only at encode, so 1,048,576 one-byte items
    // charged 1,048,576 bytes -- exactly the 1 MiB budget, admitted -- while
    // `decode_with` post-fix charges one `String` slot per item on top of
    // the text. Same fixture as
    // `r2_dec03r3_f1r1_f1_constraint_enum_slots_refuse_one_byte_flood`,
    // asserted here on the ENCODE side under the SAME 1 MiB profile, plus
    // the exact boundary and the decode round-trip under the same budget,
    // so the encode charge is pinned equal to the decode charge, not merely
    // over. The 1 MiB leg holds on every target: the derived charge is at
    // least 13 x 1,048,576 bytes (`size_of::<String>()` is at least 12).
    let module = constrained_enum_flood_module(1_048_576);
    let charge = 1_048_576u64 * (std::mem::size_of::<String>() as u64 + 1);
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(1 << 20)),
        1 << 20,
        &format!(
            "a 1 MiB budget must refuse {charge} bytes of constraint enum-item Strings at encode"
        ),
    );
    // Exact boundary: the derived charge admits, one byte less refuses.
    let admit_encode_msg = format!(
        "a {charge}-byte budget must admit exactly 1,048,576 x ({} + 1) bytes at encode",
        std::mem::size_of::<String>()
    );
    let image = encode_with_limits(&module, with_decoded_budget(charge)).expect(&admit_encode_msg);
    let admit_decode_msg = format!(
        "a {charge}-byte budget must admit exactly 1,048,576 x ({} + 1) bytes at decode",
        std::mem::size_of::<String>()
    );
    let decoded = decode_with(&image, with_budget(charge)).expect(&admit_decode_msg);
    assert_eq!(count_constraint_enum_items(&decoded), 1_048_576);
    expect_encode_refuses_decoded_budget(
        encode_with_limits(&module, with_decoded_budget(charge - 1)),
        charge - 1,
        &format!(
            "a {}-byte budget must refuse {charge} bytes of constraint enum-item Strings at encode",
            charge - 1
        ),
    );
    assert_limit(&assert_refuses(
        decode_with(&image, with_budget(charge - 1)),
        &format!(
            "a {}-byte budget must refuse {charge} bytes of constraint enum-item Strings at decode",
            charge - 1
        ),
    ));
}

#[test]
fn r2_dec03_prov1402_provenance_capacity_within_decoded_budget() {
    // Row 1402 (HIGH, row-1323 formal review round 3, finding F1):
    // `Validated::provenance()` reserved `count.min(1024)` and grew by
    // doubling, so 1,025 entries decoded at exactly the charge retained a
    // 2,048-slot Vec (131,072 bytes of ProvEntry structs) against a
    // 71,750-byte ceiling -- 1.83x the budget. The fix reserves the exact
    // feasible count, so the retained structs (1,025 x 64 = 65,600 bytes)
    // fit inside the charge. The fixture charges nothing else: one Null
    // node costs 0, there are no bindings, no annotations, no extensions,
    // and the entries carry no Text values and no producer/model/tool.
    // Charge: 1,025 x 6-byte keys ("k{i:05}") = 6,150 + 1,025 x 64 =
    // 65,600, total 71,750 bytes. Wire block 96 + 1,025*16 = 16,496 B,
    // under the default max_prov_bytes (65,536), so the default profile
    // admits it with no raised ceiling.
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    module.set_provenance(Some(Provenance {
        producer: None,
        timestamp_ms: 1,
        model: None,
        tool: None,
        parent: None,
        entries: (0..1_025)
            .map(|i| ProvEntry {
                key: format!("k{i:05}"),
                value: ProvValue::Flag(i % 2 == 0),
            })
            .collect(),
    }));
    let image = encode(&module).expect("encode 1,025-entry provenance module");
    let charge = 1_025u64 * 6 + 1_025u64 * std::mem::size_of::<ProvEntry>() as u64;
    assert_eq!(
        charge, 71_750,
        "charge arithmetic: 6,150 key bytes + 65,600 struct bytes"
    );
    let opts = DecodeOpts {
        limits: Limits {
            max_decoded_bytes: charge,
            ..Limits::default()
        },
        verify_hash: true,
        verify_canonical: false,
    };
    let prov = decode_provenance_with(&image, opts)
        .expect("a charge-sized budget must admit exactly 71,750 bytes")
        .expect("provenance present");
    assert_eq!(prov.entries.len(), 1_025);
    assert!(
        prov.entries.capacity() as u64 * std::mem::size_of::<ProvEntry>() as u64 <= charge,
        "retained provenance capacity ({} slots x {} B = {} B) must fit the {}-byte charge",
        prov.entries.capacity(),
        std::mem::size_of::<ProvEntry>(),
        prov.entries.capacity() * std::mem::size_of::<ProvEntry>(),
        charge
    );
}

#[test]
fn r2_inf_dec03_row1345_node_arena_outside_decoded_budget() {
    // CAND-R2-INF-ENC-02-R3-MIRROR-01-R1-F4-R1-F3-R1-F1 (LOW, row 1345;
    // row-1323 formal review rounds 1-2, F1/F4): the row-1323 caveat --
    // the decoded-bytes budget bounds the materialised output "plus the
    // node arena (`max_nodes` entries)" -- was only word-pinned in
    // tests/doc_gate.rs. Nothing failed if `check_decoded_budget` started
    // charging the arena, or if the allocation order in
    // `decode_validated` regressed (budget check before the arena
    // allocation). These three legs pin the behaviour at runtime:
    //
    // 1. A one-node `Null` root charges 0 decoded bytes, so it must decode
    //    `Ok` under a 1-byte budget -- even though the arena holds one
    //    `Inode`, which is larger than 1 byte (asserted, not assumed):
    //    charging the arena would refuse it with "decoded bytes".
    // 2. The round-1 shape: a 1,024-node zero-payload `Ref`/`Int` chain
    //    (one `Int`, 1,023 `Ref`s -- wire kinds 2 and 11, both in the
    //    charge-0 arm of `check_decoded_budget`) must decode `Ok` under
    //    `max_decoded_bytes: 1, max_nodes: 1024` -- the arena alone is
    //    1,024 `Inode`s, so any arena charge refuses it. The count sits
    //    exactly on the ceiling, so the leg also pins that `max_nodes` is
    //    inclusive. Depth 1,024 is inside the default 4,096 ceiling.
    // 3. A module over `max_nodes` must refuse with `infinity/limit`
    //    kind `"nodes"` before any allocation: `Validated::new` refuses
    //    the node count in `validate_counts`, ahead of `decode_validated`.
    assert!(
        std::mem::size_of::<Inode>() > 1,
        "the pin needs an arena entry larger than the 1-byte budget: size_of::<Inode>() = {}",
        std::mem::size_of::<Inode>()
    );
    let mut module = InfinityModule::new();
    let root = module.push(Inode::Null);
    module.set_root(Some(root));
    let image = encode(&module).expect("encode one-node Null module");
    let decoded = decode_with(&image, with_budget(1))
        .expect("a charge-0 Null root must decode under a 1-byte budget");
    assert_eq!(
        decoded.node_count(),
        1,
        "the decoded Null module must hold exactly 1 node"
    );
    let mut chain = InfinityModule::new();
    let mut prev = chain.push(Inode::Int(0));
    for _ in 1..1024 {
        prev = chain.push(Inode::Ref(prev));
    }
    chain.set_root(Some(prev));
    assert_eq!(
        chain.node_count(),
        1024,
        "the chain fixture must hold exactly 1,024 nodes"
    );
    let chain_image = encode(&chain).expect("encode 1,024-node Ref/Int chain");
    let decoded_chain = decode_with(
        &chain_image,
        DecodeOpts {
            limits: Limits {
                max_decoded_bytes: 1,
                max_nodes: 1024,
                ..Limits::default()
            },
            verify_hash: true,
            verify_canonical: false,
        },
    )
    .expect("a 1,024-node zero-payload chain must decode under a 1-byte budget at max_nodes 1024");
    assert_eq!(
        decoded_chain.node_count(),
        1024,
        "the decoded chain must hold exactly 1,024 nodes"
    );
    let mut small = InfinityModule::new();
    let mut prev = small.push(Inode::Int(0));
    for _ in 1..3 {
        prev = small.push(Inode::Ref(prev));
    }
    small.set_root(Some(prev));
    let small_image = encode(&small).expect("encode 3-node Ref/Int module");
    let err = assert_refuses(
        decode_with(
            &small_image,
            DecodeOpts {
                limits: Limits {
                    max_nodes: 2,
                    ..Limits::default()
                },
                verify_hash: true,
                verify_canonical: false,
            },
        ),
        "a 3-node module under max_nodes 2 must refuse",
    );
    assert_limit(&err);
    match err {
        active_infinity::Error::Limit { kind, limit } => {
            assert_eq!(kind, "nodes", "the refusal kind must be nodes, got {kind}");
            assert_eq!(
                limit, 2,
                "the refusal limit must be max_nodes 2, got {limit}"
            );
        }
        other => {
            panic!("a 3-node module under max_nodes 2 must refuse with nodes/2, got {other:?}")
        }
    }
}
