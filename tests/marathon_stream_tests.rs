//! Marathon section I-06: the stream and delta codec.

use active_infinity::stream::{
    apply_delta, decode_stream, encode_stream, DeltaOp, Frame, FrameKind, StreamDecoder,
    StreamEncoder, MAX_FRAME_PAYLOAD,
};
use active_infinity::{encode, AnnotationKind, InfinityModule, Inode, NodeId};

/// A base whose ids are already canonical, which is what a stream carries: the
/// delta ops refer to the reassembled arena, so they must be computed against it.
fn base_module() -> InfinityModule {
    let module = raw_base_module();
    active_infinity::decode(&encode(&module).expect("encode")).expect("decode")
}

fn raw_base_module() -> InfinityModule {
    let mut module = InfinityModule::new();
    let name = module.push(Inode::Str("gateway".to_string()));
    let port = module.push(Inode::Int(8080));
    let root = module.push(Inode::Table {
        fields: vec![("name".to_string(), name), ("port".to_string(), port)],
    });
    module.set_root(Some(root));
    module.bind("gateway", root);
    module
}

#[test]
fn a_failed_frame_does_not_consume_its_sequence_number() {
    // `push` incremented the expected sequence before processing, so one bad frame
    // wedged the decoder: the retry reported `stream-sequence` instead of the
    // real fault.
    let base = base_module();
    let frames = active_infinity::stream::encode_stream(&base, 4096).expect("frames");
    let mut decoder = active_infinity::stream::StreamDecoder::new();
    decoder.push(&frames[0]).expect("begin");
    let mut broken = frames[1].clone();
    assert_eq!(broken.kind, active_infinity::stream::FrameKind::Batch);
    broken.payload[0] = 99; // no such section
    let error = decoder.push(&broken).expect_err("the bad frame is refused");
    assert_eq!(error.code(), "infinity/stream-state", "{error:?}");
    // The retry with the real frame must be accepted, not reported as a sequence
    // error.
    decoder
        .push(&frames[1])
        .expect("the retried frame is accepted");
}

#[test]
fn a_generation_must_start_at_section_zero() {
    // Starting at section 1 left a hole that only failed at `End`, with a worse
    // code and after the bytes were buffered.
    let base = base_module();
    let frames = active_infinity::stream::encode_stream(&base, 4096).expect("frames");
    let mut decoder = active_infinity::stream::StreamDecoder::new();
    decoder.push(&frames[0]).expect("begin");
    let mut out_of_order = frames[1].clone();
    out_of_order.payload[0] = 1;
    let error = decoder
        .push(&out_of_order)
        .expect_err("a batch that skips section 0 is refused");
    assert_eq!(error.code(), "infinity/stream-state", "{error:?}");
}

/// A delta frame that decodes a fragment and then fails on trailing bytes must
/// leave the decoded-byte accounting where it found it: otherwise a peer poisons
/// the budget with refused frames that never deliver anything
/// (audit AINF-001).
#[test]
fn a_refused_delta_restores_the_decoded_byte_charge() {
    let base = base_module();
    let mut fragment = InfinityModule::new();
    let leaf = fragment.push(Inode::Int(7));
    let root = fragment.push(Inode::Table {
        fields: vec![("leaf".to_string(), leaf)],
    });
    fragment.set_root(Some(root));
    let ops = vec![DeltaOp::PutNode {
        target: NodeId(0),
        fragment: Box::new(fragment),
    }];
    let mut encoder = active_infinity::StreamEncoder::new(&base, 4096).expect("encoder");
    let base_frames = encoder.frames();
    encoder.push_delta(&base, &ops).expect("delta frames");
    let all = encoder.frames();
    let delta = all[base_frames.len()].clone();
    assert_eq!(delta.kind, active_infinity::FrameKind::Delta);
    let mut corrupt = delta.clone();
    corrupt.payload.push(0xff);

    let limits = active_infinity::Limits {
        max_total_bytes: 8 << 20,
        ..active_infinity::Limits::default()
    };
    let mut decoder = active_infinity::StreamDecoder::new().with_limits(limits);
    for frame in &base_frames {
        decoder.push(frame).expect("the base frames decode");
    }
    let before = decoder.pending_decoded_bytes();
    let error = decoder
        .push(&corrupt)
        .expect_err("trailing bytes are refused");
    assert_eq!(error.code(), "infinity/stream-delta", "{error:?}");
    assert_eq!(
        decoder.pending_decoded_bytes(),
        before,
        "a refused frame kept its decoded-byte charge"
    );
    decoder
        .push(&delta)
        .expect("the corrected frame is accepted");

    // Repeated refusals cannot exhaust the budget for a valid frame.
    let mut decoder = active_infinity::StreamDecoder::new().with_limits(active_infinity::Limits {
        max_total_bytes: 4096,
        ..active_infinity::Limits::default()
    });
    for frame in &base_frames {
        decoder.push(frame).expect("the base frames decode");
    }
    for _ in 0..256 {
        let _ = decoder.push(&corrupt);
    }
    decoder
        .push(&delta)
        .expect("refusals did not poison the decoded-byte budget");
}

#[test]
fn a_rootless_fragment_places_its_first_node() {
    // Spec section 3: a fragment's node 0 (its root, or its first node when
    // rootless) is the payload. A rootless fragment therefore places its
    // first node; it is not refused: the target takes the node-0 content.
    // The decoded base is root-first (canonical order), so the target is
    // resolved by content, not assumed to be NodeId(0): NodeId(0) is the
    // root table itself.
    let base = base_module();
    let target = base
        .nodes()
        .iter()
        .position(|node| matches!(node, Inode::Str(text) if text.as_str() == "gateway"))
        .map(|index| NodeId(index as u32))
        .expect("the base holds the gateway name node");
    let mut fragment = InfinityModule::new();
    let _leaf = fragment.push(Inode::Int(7));
    let ops = vec![DeltaOp::PutNode {
        target,
        fragment: Box::new(fragment),
    }];
    let out = apply_delta(&base, &ops).expect("a rootless fragment places its first node");
    // The target was the root table's "name" field (Str("gateway")); it now
    // holds the fragment's node 0 (Int(7)), and the old content is gone.
    let placed = out
        .nodes()
        .iter()
        .position(|node| matches!(node, Inode::Int(7)))
        .expect("the target holds the fragment's first node");
    let placed = NodeId(placed as u32);
    let port = out
        .nodes()
        .iter()
        .position(|node| matches!(node, Inode::Int(8080)))
        .map(|index| NodeId(index as u32))
        .expect("the port node survives");
    assert!(
        matches!(
            out.get(out.root().expect("root")),
            Some(Inode::Table { fields })
                if fields.iter().any(|(name, id)| name.as_str() == "name" && *id == placed)
        ),
        "the root table's name field points at the placed node"
    );
    assert!(
        matches!(
            out.get(out.root().expect("root")),
            Some(Inode::Table { fields })
                if fields.iter().any(|(name, id)| name.as_str() == "port" && *id == port)
        ),
        "the root table's port field is untouched"
    );
    assert!(
        !out.nodes()
            .iter()
            .any(|node| matches!(node, Inode::Str(text) if text.as_str() == "gateway")),
        "the old target content is gone, not duplicated"
    );
    assert_eq!(
        out.node_count(),
        3,
        "the imported copy is pruned after the move"
    );
    let image = encode(&out).expect("encode");
    active_infinity::validate(&image).expect("validate");
}

#[test]
fn an_empty_fragment_is_refused() {
    // A fragment with no nodes at all has no payload (no node 0 to fall back
    // to) and is still refused at the merge boundary.
    let base = base_module();
    let fragment = InfinityModule::new();
    let ops = vec![DeltaOp::PutNode {
        target: NodeId(0),
        fragment: Box::new(fragment),
    }];
    let error = apply_delta(&base, &ops).expect_err("an empty fragment cannot be placed");
    assert_eq!(error.code(), "infinity/stream-delta", "{error:?}");
}

#[test]
fn a_delta_provenance_block_is_bounded_by_its_entry_ceiling() {
    let base = base_module();
    let entries: Vec<active_infinity::ProvEntry> = (0..16)
        .map(|index| active_infinity::ProvEntry {
            key: format!("k{index}"),
            value: active_infinity::ProvValue::Int(index as i64),
        })
        .collect();
    let ops = vec![DeltaOp::SetProvenance(Some(active_infinity::Provenance {
        producer: Some("marathon".to_string()),
        entries,
        ..active_infinity::Provenance::default()
    }))];
    let mut encoder = StreamEncoder::new(&base, 4096).expect("encoder");
    encoder.push_delta(&base, &ops).expect("delta");
    let bytes = encoder.to_bytes();
    let limits = active_infinity::Limits {
        max_prov_entries: 4,
        ..Default::default()
    };
    let mut decoder = active_infinity::stream::StreamDecoder::new().with_limits(limits);
    let error = decoder
        .push_bytes(&bytes)
        .expect_err("the entry ceiling fires before the loop");
    assert_eq!(error.code(), "infinity/limit", "{error:?}");
    assert!(
        format!("{error}").contains("delta provenance"),
        "the delta decoder is what refused it, got {error}"
    );
}

#[test]
fn binding_deltas_round_trip() {
    // The encoder wrote the binding name length as u32 while the decoder (and the
    // spec, §4) read u16, so every binding delta was misparsed on the wire.
    let base = base_module();
    let ops = vec![
        DeltaOp::SetBinding {
            name: "primary".to_string(),
            node: NodeId(0),
        },
        DeltaOp::SetAnnotation {
            node: NodeId(0),
            kind: AnnotationKind::Intent("note".to_string()),
        },
        DeltaOp::RemoveBinding {
            name: "gateway".to_string(),
        },
    ];
    let mut encoder = StreamEncoder::new(&base, 4096).expect("encoder");
    encoder.push_delta(&base, &ops).expect("delta frame");
    let bytes = encoder.to_bytes();
    let streamed = decode_stream(&bytes).unwrap_or_else(|error| panic!("decode: {error:?}"));
    let expected = apply_delta(&base, &ops).expect("apply");
    assert_eq!(streamed.image, encode(&expected).expect("encode"));
    assert_eq!(
        streamed.content_hash,
        active_infinity::content_hash(&encode(&expected).expect("encode")).expect("hash")
    );
}

#[test]
fn an_incremental_generation_resets_its_delta_budget() {
    // `pending_delta_bytes` accumulated across generations, so an honest
    // multi-generation stream eventually failed with `infinity/limit`.
    let base = base_module();
    // One long binding reset to alternating nodes: the image keeps its size, so
    // each generation is a legal incremental stream.
    let name = "b".repeat(120);
    let mut encoder = StreamEncoder::new(&base, 4096).expect("encoder");
    for step in 0..40u32 {
        let ops = vec![DeltaOp::SetBinding {
            name: name.clone(),
            node: NodeId(step % 2),
        }];
        encoder.push_delta(&base, &ops).expect("delta");
    }
    let bytes = encoder.to_bytes();
    // Each generation is a few hundred bytes; the total is well over this budget,
    // so the counter has to be per generation rather than cumulative.
    let limits = active_infinity::Limits {
        max_total_bytes: 4 << 10,
        ..Default::default()
    };
    let mut decoder = active_infinity::stream::StreamDecoder::new().with_limits(limits);
    decoder.push_bytes(&bytes).expect("the stream decodes");
    decoder.finish().expect("the stream finishes");
}

#[test]
fn a_split_frame_is_truncated_not_over_limit() {
    let frame = Frame::new(FrameKind::Batch, 0, vec![0u8; 100]);
    let bytes = frame.to_bytes();
    // Complete header, partial payload: a reader must wait for the rest rather
    // than treat an honest split as a fatal frame-length fault.
    let error = Frame::parse(&bytes[..40]).expect_err("a partial payload is truncated");
    assert_eq!(error.code(), "infinity/truncated", "{error}");
}

#[test]
fn a_failed_incremental_end_keeps_its_pending_deltas() {
    let base = base_module();
    let root = base.root().expect("root");
    let ops = vec![DeltaOp::SetAnnotation {
        node: root,
        kind: AnnotationKind::Intent("kept".into()),
    }];
    let mut encoder = StreamEncoder::new(&base, 4096).expect("encoder");
    encoder.push_delta(&base, &ops).expect("delta");
    let frames = encoder.frames();
    let end = frames.last().expect("end frame").clone();

    let mut decoder = StreamDecoder::new();
    for frame in &frames[..frames.len() - 1] {
        decoder.push_bytes(&frame.to_bytes()).expect("frame");
    }
    // A wrong declared size must not consume the pending delta.
    let mut payload = end.payload.clone();
    payload[32] ^= 0xFF;
    let bad = Frame::new(FrameKind::End, end.sequence, payload);
    let error = decoder.push_bytes(&bad.to_bytes()).expect_err("bad end");
    assert!(error.code().starts_with("infinity/"), "{error}");

    // The corrected end now succeeds and the annotation is present.
    decoder
        .push_bytes(&end.to_bytes())
        .expect("a corrected end applies the pending delta");
    let streamed = decoder.finish().expect("finish");
    assert!(
        streamed.module.annotations().iter().any(
            |annotation| matches!(&annotation.kind, AnnotationKind::Intent(text) if text == "kept")
        ),
        "the pending annotation was lost"
    );
}

/// R2-INF-STR-02: a delta generation whose `End` fails at apply (a `PutNode`
/// whose target does not exist) used to poison the decoder: the bad ops stayed
/// pending forever, every later `End` re-ran apply from the poisoned first op
/// and failed the same way, and `finish()` refused with
/// `StreamUnterminated`. The failed generation's pending ops are now
/// discarded, so a fresh `Delta`+`End` proceeds on the same decoder and the
/// base module is untouched. (A wrong-hash `End` still keeps its pending ops
/// for a corrected retry — see
/// `a_failed_incremental_end_keeps_its_pending_deltas`.)
#[test]
fn a_failed_apply_end_discards_its_pending_deltas() {
    let base = base_module();
    let frames = encode_stream(&base, 4096).expect("frames");
    let n = frames.len() as u64;

    // A valid fragment, but a target node that does not exist in the base.
    // The encoder refuses to build this generation (`push_delta` applies the
    // ops first), so the Delta frame is hand-built from the wire layout:
    // op count, then one PutNode (tag 1, target u32, fragment length u32,
    // fragment image).
    let mut fragment = InfinityModule::new();
    let leaf = fragment.push(Inode::Int(7));
    fragment.set_root(Some(leaf));
    let fragment_image = encode(&fragment).expect("fragment image");
    let mut bad_payload = Vec::new();
    bad_payload.extend_from_slice(&1u32.to_le_bytes());
    bad_payload.push(1); // PutNode
    bad_payload.extend_from_slice(&9999u32.to_le_bytes()); // no such target
    bad_payload.extend_from_slice(&(fragment_image.len() as u32).to_le_bytes());
    bad_payload.extend_from_slice(&fragment_image);
    let bad_delta = Frame::new(FrameKind::Delta, n, bad_payload);
    // The End payload is never read: apply fails before the size/hash checks.
    let bad_end = Frame::new(FrameKind::End, n + 1, vec![0u8; 40]);

    let mut decoder = StreamDecoder::new();
    for frame in &frames {
        decoder.push(frame).expect("base frame");
    }
    decoder
        .push(&bad_delta)
        .expect("the bad delta frame decodes fine");
    let error = decoder
        .push(&bad_end)
        .expect_err("apply must fail: target missing");
    assert_eq!(error.code(), "infinity/stream-delta", "{error}");

    // A fresh, valid generation on the SAME decoder must now succeed: the
    // poisoned ops are gone, the base module is untouched, and finish()
    // closes the stream.
    let ops = vec![DeltaOp::SetBinding {
        name: "recovered".to_string(),
        node: NodeId(0),
    }];
    let mut encoder = StreamEncoder::new(&base, 4096).expect("encoder");
    encoder.push_delta(&base, &ops).expect("delta");
    let delta_frames = encoder.frames();
    let good_delta = delta_frames[n as usize].clone();
    let good_end = delta_frames[n as usize + 1].clone();
    assert_eq!(good_delta.kind, FrameKind::Delta);
    assert_eq!(good_end.kind, FrameKind::End);
    // Re-sequence behind the failed End: push() rolled the expected sequence
    // back to n + 1 when the End failed.
    let good_delta = Frame::new(FrameKind::Delta, n + 1, good_delta.payload.clone());
    let good_end = Frame::new(FrameKind::End, n + 2, good_end.payload.clone());
    decoder
        .push(&good_delta)
        .expect("a fresh delta is accepted");
    decoder
        .push(&good_end)
        .expect("the fresh End applies on the same decoder");
    let streamed = decoder.finish().expect("finish");
    let expected = apply_delta(&base, &ops).expect("apply");
    assert_eq!(streamed.image, encode(&expected).expect("encode"));
    assert!(
        streamed
            .module
            .bindings()
            .iter()
            .any(|(name, _)| name == "recovered"),
        "the recovered generation's binding is present"
    );
}

/// R2-INF-STR-02 round 2: the round-1 fix cleared the failed generation's
/// pending ops and byte accounting in the apply-failure arm, but `push()`'s
/// outer error rollback restored both byte counters to their failed-generation
/// values, leaving no pending ops while retaining their accounting. A later
/// valid `Delta` then failed with `infinity/limit` under tight limits, and
/// refused frames preserved the stale snapshots, so the decoder could never
/// take a live update without being recreated. The outer rollback now
/// preserves the zeroed counters on the intentional-consumption path (the
/// sequence/frame counters are still restored, and wrong-hash / ordinary
/// frame failures still restore the full snapshot — see
/// `a_failed_incremental_end_keeps_its_pending_deltas`).
///
/// The limits are tuned so the retry fits ONLY when BOTH counters are zero
/// (measured 2026-12-03 against this tree: base image 416, bad `PutNode`
/// payload 277, its decoded charge 136, `size_of::<DeltaOp>()` 144, retry
/// `PutNode` payload 277, its decoded charge 136). With
/// `max_total_bytes = 512`: the base fits (floor 416); the bad `Delta` fits
/// (pre-check 144+277=421, post-check 136+277=413); the zeroed retry fits
/// (pre 144, post 413); stale decoded bytes alone break the retry
/// (pre-check 144+277+136=557, post-check 272+277=549); stale delta bytes
/// alone break it (pre-check 144+277+277=698, post-check 136+554=690). The
/// `pending_decoded_bytes` assertion covers the decoded counter directly;
/// the retry covers `pending_delta_bytes`, which has no public accessor.
#[test]
fn a_failed_apply_end_zeroes_its_byte_accounting() {
    let base = base_module();
    let frames = encode_stream(&base, 4096).expect("frames");
    let n = frames.len() as u64;

    // Same bad generation as the round-1 test: a valid fragment, but a
    // target node that does not exist in the base.
    let mut fragment = InfinityModule::new();
    let leaf = fragment.push(Inode::Int(7));
    fragment.set_root(Some(leaf));
    let fragment_image = encode(&fragment).expect("fragment image");
    let mut bad_payload = Vec::new();
    bad_payload.extend_from_slice(&1u32.to_le_bytes());
    bad_payload.push(1); // PutNode
    bad_payload.extend_from_slice(&9999u32.to_le_bytes()); // no such target
    bad_payload.extend_from_slice(&(fragment_image.len() as u32).to_le_bytes());
    bad_payload.extend_from_slice(&fragment_image);
    let bad_delta = Frame::new(FrameKind::Delta, n, bad_payload);
    // The End payload is never read: apply fails before the size/hash checks.
    let bad_end = Frame::new(FrameKind::End, n + 1, vec![0u8; 40]);

    // The retry reuses the same fragment against a target that EXISTS, so
    // the only difference from the bad generation is the target node.
    let ops = vec![DeltaOp::PutNode {
        target: NodeId(0),
        fragment: Box::new(fragment),
    }];
    let mut encoder = StreamEncoder::new(&base, 4096).expect("encoder");
    encoder.push_delta(&base, &ops).expect("delta");
    let delta_frames = encoder.frames();
    let good_delta = delta_frames[n as usize].clone();
    let good_end = delta_frames[n as usize + 1].clone();
    assert_eq!(good_delta.kind, FrameKind::Delta);
    assert_eq!(good_end.kind, FrameKind::End);

    let limits = active_infinity::Limits {
        max_total_bytes: 512,
        ..active_infinity::Limits::default()
    };
    let mut decoder = StreamDecoder::new().with_limits(limits);
    for frame in &frames {
        decoder.push(frame).expect("base frame");
    }
    decoder
        .push(&bad_delta)
        .expect("the bad delta frame decodes fine");
    let error = decoder
        .push(&bad_end)
        .expect_err("apply must fail: target missing");
    assert_eq!(error.code(), "infinity/stream-delta", "{error}");

    // The reviewer's missing assertion: immediately after the failed apply,
    // the decoded-byte accounting is zero — the failed generation consumed it.
    assert_eq!(
        decoder.pending_decoded_bytes(),
        0,
        "a failed apply left stale decoded-byte accounting behind"
    );

    // And a fresh, valid generation on the SAME decoder must now succeed
    // under these limits: it fits only when BOTH byte counters are zero, so
    // this also proves pending_delta_bytes (which has no public accessor).
    // Re-sequence behind the failed End: push() rolled the expected sequence
    // back to n + 1 when the End failed.
    let good_delta = Frame::new(FrameKind::Delta, n + 1, good_delta.payload.clone());
    let good_end = Frame::new(FrameKind::End, n + 2, good_end.payload.clone());
    decoder
        .push(&good_delta)
        .expect("a fresh delta is accepted");
    decoder
        .push(&good_end)
        .expect("the fresh End applies on the same decoder");
    let streamed = decoder.finish().expect("finish");
    assert!(
        matches!(streamed.module.nodes()[0], Inode::Int(7)),
        "the recovered generation replaced node 0 with the fragment root"
    );
}

#[test]
fn a_dangling_annotation_expression_is_a_stream_delta() {
    let base = base_module();
    let root = base.root().expect("root");
    let error = apply_delta(
        &base,
        &[DeltaOp::SetAnnotation {
            node: root,
            kind: AnnotationKind::Constraint {
                source: "x".into(),
                expr: NodeId(9_999),
            },
        }],
    )
    .expect_err("a dangling constraint expression is refused");
    assert_eq!(error.code(), "infinity/stream-delta", "{error}");
}

#[test]
fn a_chunk_that_cannot_fit_a_frame_is_refused() {
    let base = base_module();
    let error = encode_stream(&base, MAX_FRAME_PAYLOAD as usize)
        .expect_err("a batch payload would exceed the frame ceiling");
    assert_eq!(error.code(), "infinity/invalid-argument", "{error}");
}

#[test]
fn a_delta_immutable_flag_of_two_is_refused() {
    let base = base_module();
    let frames = encode_stream(&base, 4096).expect("stream");
    let last = frames.last().expect("frames").sequence;
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.push(5); // SetAnnotation
    payload.extend_from_slice(&0u32.to_le_bytes()); // node 0
    payload.push(2); // AiImmutable
    payload.push(2); // out of range
    let delta = Frame::new(FrameKind::Delta, last + 1, payload);
    let mut bytes = Vec::new();
    for frame in &frames {
        bytes.extend_from_slice(&frame.to_bytes());
    }
    bytes.extend_from_slice(&delta.to_bytes());
    let error = decode_stream(&bytes).expect_err("flag 2 is not canonical");
    assert_eq!(error.code(), "infinity/stream-delta", "{error}");
}

#[test]
fn a_newer_minor_generation_is_a_minor_version_error() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&active_infinity::FORMAT_MAJOR.to_le_bytes());
    payload.extend_from_slice(&(active_infinity::FORMAT_MINOR + 1).to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&active_infinity::dialect_hash().to_le_bytes());
    payload.extend_from_slice(&224u64.to_le_bytes());
    let begin = Frame::new(FrameKind::Begin, 0, payload);
    let mut decoder = StreamDecoder::new();
    let error = decoder
        .push_bytes(&begin.to_bytes())
        .expect_err("a newer minor is refused");
    assert_eq!(error.code(), "infinity/version-minor", "{error}");
}

/// A frame checksum fault is a framing fault, not the image content hash: a
/// consumer that retries a frame must not be sent down the image path. The two
/// were one code until cross-cutting pass 1, #6.
#[test]
fn a_corrupt_frame_checksum_is_a_framing_fault() {
    let mut bytes = Frame::new(FrameKind::Batch, 0, b"payload".to_vec()).to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let error = Frame::parse(&bytes).expect_err("the checksum disagrees");
    assert_eq!(error.code(), "infinity/stream-checksum", "{error}");
    assert!(error.is_fatal(), "a corrupt frame is a permanent fault");
}

/// `try_new` is the fallible constructor for a payload size from input; `new`
/// keeps its documented panic for a caller bug.
#[test]
fn frame_try_new_refuses_an_oversized_payload() {
    let error = Frame::try_new(
        FrameKind::Batch,
        0,
        vec![0u8; MAX_FRAME_PAYLOAD as usize + 1],
    )
    .expect_err("the payload cannot fit a frame");
    assert_eq!(error.code(), "infinity/too-large", "{error}");
    assert!(Frame::try_new(FrameKind::Batch, 0, vec![0u8; 8]).is_ok());
}

/// A complete frame whose payload contradicts its kind cannot be fixed by more
/// bytes, so it is a fatal payload fault rather than an incomplete read.
#[test]
fn a_complete_frame_with_a_wrong_payload_length_is_a_payload_fault() {
    let frame = Frame::new(FrameKind::Begin, 0, vec![0u8; 23]);
    let mut decoder = StreamDecoder::new();
    let error = decoder
        .push_bytes(&frame.to_bytes())
        .expect_err("a 23-byte Begin is refused");
    assert_eq!(error.code(), "infinity/stream-payload", "{error}");
    assert!(error.is_fatal(), "{error}");
    assert!(!error.is_incomplete(), "{error}");
}

/// The stream types carry raw section bytes, including the secrets heap, so
/// their Debug output must be a summary.
#[test]
fn the_stream_debug_forms_do_not_print_payload_bytes() {
    // R2-INF-CANON-02, Option A: a plain `Str` value equal to a secret is
    // refused at encode like a label is (the same public-heap leak), so
    // the streaming fixture keeps the secret bytes in the image with a
    // value that is NOT the secret -- "probe" still starts with the same
    // bytes, so a Debug form that printed payload bytes would still trip
    // the assertion below. The old equal-value fixture is refused --
    // pinned by `a_stream_value_equal_to_a_secret_is_refused` below.
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Str("probe".into()));
    let secret = module.push(Inode::Secret(active_infinity::SecretBytes::from("prob")));
    let root = module.push(Inode::Table {
        fields: vec![("v".into(), value), ("s".into(), secret)],
    });
    module.set_root(Some(root));

    let frames = encode_stream(&module, 64).expect("stream");
    for frame in &frames {
        let text = format!("{frame:?}");
        assert!(
            !text.contains("112, 114, 111, 98"),
            "payload leaked: {text}"
        );
        assert!(text.contains("payload_len"), "{text}");
    }
    let mut bytes = Vec::new();
    for frame in &frames {
        bytes.extend_from_slice(&frame.to_bytes());
    }
    let streamed = decode_stream(&bytes).expect("decode");
    let text = format!("{streamed:?}");
    assert!(!text.contains("112, 114, 111, 98"), "image leaked: {text}");
    assert!(text.contains("image_len"), "{text}");
}

/// A plain `Str` value equal to a secret is refused at encode, like a
/// label is: the value would land verbatim in the public string heap.
/// (R2-INF-CANON-02; the probe in the implementation record shows the
/// heap check cannot scope to labels only without leaving this leak open.)
#[test]
fn a_stream_value_equal_to_a_secret_is_refused() {
    let mut module = InfinityModule::new();
    let value = module.push(Inode::Str("prob".into()));
    let secret = module.push(Inode::Secret(active_infinity::SecretBytes::from("prob")));
    let root = module.push(Inode::Table {
        fields: vec![("v".into(), value), ("s".into(), secret)],
    });
    module.set_root(Some(root));
    let error = encode_stream(&module, 64).expect_err("a Str value equal to a secret is refused");
    assert_eq!(error.code(), "infinity/encode", "{error}");
    assert!(error.to_string().contains("secret"), "{error}");
}

/// One caller-supplied chunk is bounded before it is copied into the frame
/// buffer. `push_bytes` extended first, so a single huge slice allocated its
/// full size before any frame could be refused (cross-cutting pass 3, #5).
#[test]
fn a_single_oversized_chunk_is_refused_before_it_is_buffered() {
    let limits = active_infinity::layout::Limits {
        max_total_bytes: 1024,
        ..active_infinity::layout::Limits::default()
    };
    let mut decoder = StreamDecoder::new().with_limits(limits);
    // One byte past the largest buffer this decoder can ever need: the image
    // ceiling, one maximal frame and its header.
    let oversized = vec![0u8; MAX_FRAME_PAYLOAD as usize + 2048];
    let error = decoder
        .push_bytes(&oversized)
        .expect_err("the chunk is refused");
    assert_eq!(error.code(), "infinity/limit", "{error}");
}
